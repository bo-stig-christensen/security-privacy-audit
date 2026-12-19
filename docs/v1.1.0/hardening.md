# Phase 2.1.2 · Hardening the optional inspection tools

This is development work toward 1.1.0. Use the reviewed branch checkout for testing. Leave installed copies and the 1.0.0 checksum list alone. The older eight-file installer is pinned to 1.0.0 and cannot deploy this revision.

## Migration

Keep the entire `scripts/` directory together. Both entry points import `audit_safety.py`. The archive tool also imports `archive_limits.py`. The helpers require Python 3.10+ and use only the standard library. Run them from a trusted checkout outside the inspected material.

```sh
python -I -B scripts/audit_static.py SOURCE_DIRECTORY --format json
python -I -B scripts/inspect_artifact.py ARCHIVE --source-dir SOURCE_DIRECTORY
```

Use absolute local paths or direct relative paths without parent segments. The existing Python signatures, CLI switches, numeric defaults and v1 JSON field shapes remain available. Stricter input rejection and sanitized display values are deliberate. Exit 2 indicates invalid arguments or an unusable input. Exit 0 means the tool produced a result. Always inspect its coverage.

| Change | Behavior to expect |
| --- | --- |
| F-001 · Archive names | Validate components before constructing a comparison path and check again after prefix mapping. Support an ordinary leading `./`. Reject ambiguous, rooted and device names. Keep missing sources separate from content mismatches. Repeated case-insensitive mapped names are flagged. |
| F-002 · Local boundaries | Check the root, ancestors and child entries without resolving links first. Refuse symbolic links, junctions, unsafe reparse points, multiply linked files and special files. Check file identity after opening. Windows uses file attributes even on Python versions without a junction API. |
| F-003 · Output | Replace absolute input names with labels. Hide recognizable sensitive names, unusual labels and host-like stems behind stable aliases. Leave ordinary relative locations available. Only `--show-hosts` requests literal URL hosts from source text. Both commands withhold raw parser and filesystem messages. |
| F-004 · Work and output limits | `coverage.status` is `partial` whenever an omission is recorded. `coverage.reasons` counts gap events. `totals_known` describes enumeration only. Independently check truncation flags, `files_not_reported` and mismatch counts. A complete inventory can contain confirmed mismatches. |
| F-005 · Discovery | The optional environment description now lives in the body of `SKILL.md`. The skill name, license, description and version remain intact. Discovery and metadata validation require separate checks. |

## Limits and exclusions

| Resource | Bound |
| --- | --- |
| Static scan | Default 12,000 selected files and 2,000,000 bytes per file. Hard ceilings of 100,000 selected files, 8,000,000 bytes per file and 10,000 retained findings. |
| Traversal | At most 100,000 processed entries, 64 levels below the root, 80,000,000 charged bytes, 2,000,000 lines and 20,000 characters per line. A lookahead can identify that more entries remain. |
| Static output | Default 4,000 retained findings, 300 gap examples and 400 optional hosts. Repeated gaps can refer to one file. |
| Raw archive | At most 128,000,000 bytes held in memory before parsing. The tool rejects larger raw inputs. The digest covers this exact snapshot. |
| Archive inventory | Default 12,000 members, 8,000,000 bytes per member, 80,000,000 total bytes and 400 displayed entries. Hard ceilings of 50,000, 32,000,000, 128,000,000 and 4,000 respectively. Local comparison reads have a separate budget of the same size as member reads. |
| ZIP index | Verify byte layout and count before constructing the standard-library index. An over-limit index stops inspection before any member is opened. Index limit 4,000,000 bytes. |
| TAR stream | Limit expanded data to the configured content budget plus 16,000,000 bytes for headers, padding and skipped data. Limit extensions to 16,384 bytes each, four successive extensions, 4,000,000 bytes in total and 4,096 global metadata bytes. |
| Archive paths and output | At most 4,096 path characters and 64 components with 255 characters per component. Retain up to 300 flag examples, 200 differences and 100 compiled paths. |
| Package manifests | Up to 2,000,000 bytes. Duplicate fields, invalid numeric constants and malformed script maps create explicit gaps. |

The archive reader handles ordinary stored and deflated ZIP-family members, TAR, gzip, bzip2 and bounded single-stream XZ TAR. Unsupported layouts, encrypted members, unsupported ZIP compression methods, sparse files and ambiguous input must be reviewed separately. The TAR checks depend on standard-library parser internals. Keep the metadata tests in the interpreter matrix. Memory use also includes decoded data and parser objects. These bounds do not replace operating system limits.

## Assurance and verification

Use a stable local snapshot with no concurrent writers. Do not rely on these checks to exclude every race, mounted remote filesystem, host process or network event. Keep inventories private. Filename matching cannot identify every sensitive label, and hashes can correlate files. Inspect excerpts before sharing them.

From a trusted checkout run the complete suite with synthetic data.

```sh
python -I -B -m unittest discover -s tests -v
```

On Windows confirm that `test_native_windows_junction` reports `ok`. This test creates and removes a junction between disposable local fixture directories. On Linux confirm the FIFO and link tests run. A simulated reparse point supplements the Windows test. It cannot certify native behavior. Record platform-specific skips and rerun any failed checks before recommending deployment.

The [historical baseline](baseline.json) remains immutable. Regenerate and verify the release manifest from the final reviewed package during release preparation.
