"""Bound the work done by archive parsers before callers see individual entries."""
from __future__ import annotations

import bz2
import gzip
import io
import lzma
import struct
import tarfile
from contextlib import contextmanager

MAX_ARCHIVE_BYTES = 128_000_000
MAX_INDEX_BYTES = 4_000_000
MAX_TAR_EXTENSION = 16_384
MAX_TAR_OVERHEAD = 16_000_000
MAX_TAR_EXTENSIONS = 4
MAX_GLOBAL_METADATA = 4096
MAX_PATH = 4096
MAX_COMPONENTS = 64
MAX_MEMBERS = 50_000
MAX_MEMBER_BYTES = 32_000_000
MAX_TOTAL_BYTES = 128_000_000
MAX_REPORTED = 4000

# End of central directory and the fixed prefix of a central directory entry.
_END = struct.Struct("<4s4H2LH")
_CENTRAL = struct.Struct("<4s24x3H12x")


class Incomplete(Exception):
    """Stop parsing with a fixed, non-sensitive reason code."""


def check_zip_index(data: bytes, max_members: int) -> None:
    """ZipFile eagerly materializes its entire index. Check it before opening."""
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 65535 - _END.size))
    if end < 0 or end + _END.size > len(data):
        raise Incomplete("invalid_zip_index")
    _, disk, start_disk, here, total, length, offset, comment = _END.unpack_from(data, end)
    if (disk or start_disk or here != total or offset + length != end
            or end + _END.size + comment != len(data)
            or (end >= 20 and data[end - 20:end - 16] == b"PK\x06\x07")):
        raise Incomplete("unsupported_zip_layout")
    if length > MAX_INDEX_BYTES:
        raise Incomplete("max_index_bytes")
    if total > max_members:
        raise Incomplete("members_limit_exceeded")
    count = 0
    while offset < end:
        if count >= max_members:
            raise Incomplete("members_limit_exceeded")
        if offset + _CENTRAL.size > end:
            raise Incomplete("invalid_zip_index")
        marker, name, extra, note = _CENTRAL.unpack_from(data, offset)
        if marker != b"PK\x01\x02" or name > MAX_PATH:
            raise Incomplete("invalid_zip_index")
        offset += _CENTRAL.size + name + extra + note
        count += 1
    if offset != end or count != total:
        raise Incomplete("invalid_zip_index")


class _TarReader:
    """Forward-only reader. Limit expanded bytes even when skipping content."""
    def __init__(self, stream, remaining):
        self.stream = stream
        self.remaining = remaining

    def read(self, n):
        if n < 0:
            raise Incomplete("invalid_tar_read")
        data = self.stream.read(min(n, self.remaining + 1))
        self.remaining -= len(data)
        if self.remaining < 0:
            raise Incomplete("max_tar_stream_bytes")
        return data


def _tar_info():
    # Keep counters private to each call, including concurrent inventories.
    class GuardedInfo(tarfile.TarInfo):
        chain = 0
        metadata = 0
        seen = 0
        global_bytes = 0

        @classmethod
        def fromtarfile(cls, archive):
            # TarFile.next otherwise suppresses malformed headers after the first.
            try:
                return super().fromtarfile(archive)
            except tarfile.EOFHeaderError:
                raise
            except tarfile.HeaderError:
                if cls.seen:
                    raise Incomplete("invalid_tar_header") from None
                raise

        def _proc_member(self, archive):
            # This dispatch occurs after parsing the fixed 512-byte header and
            # before its extension payload is consumed, including nested headers.
            cls = type(self)
            cls.seen += 1
            if self.type == tarfile.XGLTYPE:
                cls.global_bytes += self.size
                if cls.global_bytes > MAX_GLOBAL_METADATA:
                    raise Incomplete("max_tar_global_metadata")
            if self.size < 0 or self.type == tarfile.GNUTYPE_SPARSE:
                raise Incomplete("unsupported_tar_header")
            if self.type in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE,
                             tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK):
                cls.chain += 1
                cls.metadata += self.size
                if (cls.chain > MAX_TAR_EXTENSIONS or self.size > MAX_TAR_EXTENSION
                        or cls.metadata > MAX_INDEX_BYTES):
                    raise Incomplete("max_tar_metadata")
            else:
                cls.chain = 0
            return super()._proc_member(archive)

        # GNU sparse extensions consume additional data during header parsing.
        # Disallow them before the stdlib attempts to build sparse maps.
        def _reject_sparse(self, *args, **kwargs):
            raise Incomplete("unsupported_sparse_member")

        _proc_gnusparse_00 = _proc_gnusparse_01 = _proc_gnusparse_10 = _reject_sparse

    return GuardedInfo


@contextmanager
def open_tar(data: bytes, max_total: int):
    # Disable tarfile compression autodetection so every decompressor has an
    # expansion budget, including skipped members and metadata.
    if not hasattr(tarfile.TarInfo, "_proc_member"):
        raise Incomplete("unsupported_tar_parser")
    budget = max_total + MAX_TAR_OVERHEAD
    raw = io.BytesIO(data)
    if data.startswith(b"\x1f\x8b"):
        stream = gzip.GzipFile(fileobj=raw, mode="rb")
    elif data.startswith(b"BZh"):
        stream = bz2.BZ2File(raw, "rb")
    elif data.startswith(b"\xfd7zXZ\x00"):
        decoder = lzma.LZMADecompressor(memlimit=64 * 1024 * 1024)
        expanded = decoder.decompress(data, max_length=budget + 1)
        if len(expanded) > budget or not decoder.eof or decoder.unused_data:
            raise Incomplete("unsupported_xz_stream")
        stream = io.BytesIO(expanded)
    else:
        stream = raw

    with stream:
        limited = _TarReader(stream, budget)
        with tarfile.open(fileobj=limited, mode="r|", tarinfo=_tar_info()) as archive:
            yield archive
            # One zero block terminates stdlib enumeration. Verify the rest
            # instead of silently ignoring trailing or concatenated content.
            padding = 0
            while block := archive.fileobj.read(65536):
                if block.strip(b"\x00"):
                    raise Incomplete("trailing_tar_data")
                padding += len(block)
            if padding < tarfile.BLOCKSIZE or padding % tarfile.BLOCKSIZE:
                raise Incomplete("incomplete_tar_padding")
