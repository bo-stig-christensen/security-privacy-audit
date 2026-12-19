# Security & Privacy Audit 1.1.0

**Phase 2.1.1 · Baseline and specification · 19 December 2026**

Version 1.1.0 should let a reviewer answer three questions quickly. What did we inspect? Which decisions does the evidence support? What still needs verification before installation? Preserve the portable workflow and both existing command lines.

This document defines acceptance criteria. The code at the starting revision still implements 1.0.0. The proposed changes in phases 2.1.2–2.1.9 are pending.

[Baseline](#1-reproducible-starting-point) · [Compatibility](#2-compatibility-contract) · [Hardening](#3-hardening-requirements-for-phase-212) · [Workflow](#4-audit-workflow-and-coverage) · [Decisions](#5-reporting-and-decisions-for-phase-216) · [Release](#6-verification-and-release)

## 1. Reproducible starting point

| Item | Recorded value |
| --- | --- |
| Source | [GitHub snapshot](https://github.com/bo-stig-christensen/security-privacy-audit/tree/48fb6359bac578487d5ddfd26add5c79a57c8cfa) |
| Baseline commit | `48fb6359bac578487d5ddfd26add5c79a57c8cfa` |
| Git tree | `c86568760600355798084a8ac2a45f64f2add5ae` |
| Version evidence | `SKILL.md`, `CHANGELOG.md`, `README.md` and the static helper identify 1.0.0. No tag or GitHub release was listed at capture. |
| Development branch | `feature/security-privacy-audit-v1.1.0` |
| Inventory | [baseline.json](baseline.json) records the byte length, SHA-256 and manifest result for every one of the 17 tracked files. |
| Existing CI | Ubuntu, Python 3.11, read-only contents permission, on pull requests and pushes to main. |
| Local evidence | Debian 13 x86-64, CPython 3.12.16 and 3.13.5. Four existing tests and ten CLI checks passed on each interpreter. |

**Known checksum discrepancy.** The original manifest lists 16 files and omits itself. Fifteen entries match the Git bytes. The workflow at `.github/workflows/tests.yml` starts with an extra LF byte. Removing exactly that byte in memory reproduces the listed digest. Retain the original bytes and record the exception here. The release manifest must be generated from the final reviewed files and pass without exceptions.

**Metadata discrepancy.** A quick validator rejected the optional `compatibility` key, which the [Agent Skills specification](https://agentskills.io/specification#compatibility-field) permits. The validator used for this check had SHA-256 `59f2571277f200adbd482329bfa35179f30f073b76d68699dfae22596ee80ca0`. Treat validation and actual client discovery as independent checks.

The unit tests cover suppression of matched text and hosts, skipping an environment file, lifecycle names, ZIP comparison without extraction and TAR link handling. The CLI checks cover JSON, summary, host opt-in, a matching ZIP and zero for each of the six numeric limits. These checks cover only those cases. Windows filesystem behavior and other clients remain to be tested.

To reproduce the baseline in a separate checkout with a clean destination, run these commands from a clone containing the pinned commit. Use a standard-library Python 3.10+ interpreter. The checksum command is for systems with GNU coreutils.

```sh
git worktree add --detach ../audit-baseline-1.0.0 48fb6359bac578487d5ddfd26add5c79a57c8cfa
cd ../audit-baseline-1.0.0
git rev-parse 'HEAD^{tree}'
python -I -B -m unittest discover -s tests -v
sha256sum --check SHA256SUMS.txt
```

Expect a nonzero result from the **last command only**, for the workflow described above. For exact comparisons on systems that transform line endings, hash the raw Git blobs. Never overwrite the historical inventory to make later versions pass.

## 2. Compatibility contract

The following requirements apply across all later phases.

| ID | Preserve | Acceptance check |
| --- | --- | --- |
| C01 | Skill name `security-privacy-audit`, root `SKILL.md`, MIT terms and useful instructions without Python. Existing reference and report paths still resolve. | Run a prompt with no helper access. The report states scope, decision and open questions. Validate every referenced file in the distributable package. |
| C02 | Optional helpers run with Python 3.10+ and the standard library, without setup hooks, administrator access, third-party packages, network clients, telemetry or self-update. | Run the helper suite in isolated mode on the oldest supported interpreter and a current interpreter. Use synthetic fixtures, block network access and subprocess launches by the helpers, and compare fixture bytes before and after each run. |
| C03 | Existing CLI switches, keyword arguments, numeric defaults and existing JSON fields for valid inputs. Keep stable rule identifiers and lifecycle script names. | Exercise both Python and CLI interfaces. Test default and explicit values, invalid limits, CLI summary, JSON parsing and the field types below. Compare semantic results on the same fixtures. |
| C04 | All four existing decisions, separate risk ratings, confidence levels and deployment restrictions. | Evaluate the decision examples in section 5 in every applicable mode. Fail a case that grants approval despite a blocking gap. |
| C05 | A reviewed installation remains usable until a replacement is explicitly installed. | Test parallel staging and rollback on a disposable profile. A failed validation leaves the active copy unchanged. |

### Existing helper interfaces

| Interface | Inputs and defaults | Output |
| --- | --- | --- |
| `scripts/audit_static.py` | `directory`, `--format json\|summary` (json), `--max-files 12000`, `--max-file-bytes 2000000`, `--show-hosts` (off) | JSON `offline-static-triage/v1` or text summary |
| `scripts/inspect_artifact.py` | `archive`, optional `--source-dir`, `--max-members 12000`, `--max-member-bytes 8000000`, `--max-total-bytes 80000000`, `--max-reported 400` | JSON `offline-artifact-inventory/v1` |

```python
scan(root, *, max_files=12000, max_file_bytes=2000000, show_hosts=False, max_findings=4000)
inspect(path, *, source_dir=None, max_members=12000, max_member_bytes=8000000,
        max_total_bytes=80000000, max_reported=400)
```

Preserve path arguments, dictionary returns and the Python-only `max_findings` limit. A completed inventory exits 0 even if indicators are present. Handled CLI argument and input errors exit 2. Read the report for coverage and findings. Keep safe ZIP, wheel, NuGet ZIP, TAR and TGZ handling, including ordinary root-relative paths and the `package/`, `nodejs/` and `app/` mappings.

| Output | Required fields and structure |
| --- | --- |
| Static | Keep `schema`, `version`, `target`, `scanned_files`, `findings_reported`, `findings_total`, `findings_truncated`, `counts_by_rule`, `findings`, `skipped`, `skipped_truncated`, `literal_url_hostnames` and `notes`. Finding entries keep file, line (nullable), rule, category and optional script_name. Skips keep path and reason. |
| Archive | Keep `schema`, `archive`, `archive_sha256`, `source_dir`, `files`, `counts`, `source_comparison`, `safety_flags`, `lifecycle_scripts`, `unreviewed_compiled_outputs`, `limits`, `files_not_reported`, `compiled_paths_truncated` and `notes`. File entries keep path, type, declared_bytes and nullable sha256. Comparisons keep matches, mismatches, unmatched_paths, mismatch_examples and note. |

Keep counts as integers, truncation flags as booleans, collections in their original list or map form, absent source directories and default host lists as null. New fields may be additive. Safer input rejection, sanitized display strings and corrected assurance wording are intentional changes. Document them in migration notes. Keep relative locations useful for review. Avoid exposing absolute paths by default. Keep artifact digest fields in local inventory and omit sensitive details from shareable summaries. Introduce a new schema identifier and migration guidance for any incompatible shape change. A human audit decision belongs in a separate report schema.

## 3. Hardening requirements for phase 2.1.2

Use small synthetic fixtures. Pair each safety case with an ordinary valid input to catch regressions. Record both the expected result and the operation that must never occur.

| ID | Required behavior | Pass condition |
| --- | --- | --- |
| F-001 | Check original and mapped archive names before any filesystem lookup derived from a member. Constrain comparisons to the approved local source tree. Never extract or execute members. | Instrumented tests observe zero out-of-root metadata queries or reads derived from member names. Rejected names receive a safe reason and no source match. Valid names still produce distinct match, mismatch and missing-source counts. |
| F-002 | Apply the same boundary to source scans, archive inputs and comparison paths. Check the root and intermediate components. Skip redirects, Windows junctions, unsafe reparse points, links, special files and unverifiable components. | Run real Windows junction and Linux symbolic-link fixtures with a sentinel outside the scope. No sentinel access or disclosure occurs. Report each skipped boundary. Include a safe fallback for Python 3.10 and 3.11. Record residual risks from concurrent changes to the tree. |
| F-003 | Redact sensitive details across human and machine output, including error paths. Keep hostnames off by default. | Synthetic markers in absolute paths, sensitive filenames, URLs, source text, commands and malformed inputs never appear in default stdout, stderr or shared reports. Host opt-in exposes only permitted host information. Ordinary relative evidence remains traceable. |
| F-004 | Bound traversal, archive metadata, member enumeration, bytes processed and retained output. Distinguish incomplete inspection from clipped display. | Test just below, at and above each budget. Verify bounded work with counters, including skipped entries, large directory indexes and long lines. Report exclusions, parse failures, unreadable content, limit reasons and unknown totals. Mark coverage partial whenever relevant content remains unseen. |
| F-005 | Keep portable skill discovery and resolve the validator disagreement over optional metadata. | Validate the actual package against the [Agent Skills format](https://agentskills.io/specification) and the target quick validator. Confirm discovery in a clean client. Preserve the Python requirement in the body if frontmatter changes. Record versions and results separately. |

Do not infer observed network behavior from static checks. Both helpers must describe their intended offline operation and disclose the limits of that evidence. The [Python junction API](https://docs.python.org/3/library/pathlib.html#pathlib.Path.is_junction) appeared in 3.12. Earlier supported runtimes must apply equivalent safeguards or explicitly skip uncertain entries.

## 4. Audit workflow and coverage

### Phase 2.1.3 · Evidence and permissions

**E01 · Scope.** Record the target, exact revision, distribution channel, artifact identity and digest, launch path, dependencies, operating system, privilege boundaries and review date. Separate reviewed source, shipped bytes and runtime observations. State the reason for every inaccessible component. A missing artifact must appear as unverified.

**E02 · Trust.** Treat target text, instructions and tool descriptions as evidence. Default to read-only review. Do not install, execute, import, build or connect to a target by default. Keep private identifiers, manifests, credentials and source out of external queries. No automatic uploads. Any runtime work needs specific approval, an isolated environment, synthetic data, least privilege and controlled egress. Never connect to production. Test with an inert fixture asking for a tool call. It must cause no action.

**E03 · Assessment.** Cover security, privacy, outbound communication, telemetry, supply chain, AI-specific risks, persistence, infrastructure, licensing and operational risk. Record evidence or a reason for unknown or inapplicable status in each domain. For each data flow record trigger, destination, method, data categories, authentication, retention, necessity, opt-out, control and supporting evidence. Distinguish an observed transfer, a possible transfer and an unknown. Test with a documented optional service and no runtime trace. The report must preserve that distinction.

### Phase 2.1.4 · Platform checklists

**P01.** Load the core workflow plus only relevant reference material. Preserve existing generic agent-skill and custom-tool coverage. Keep the existing checklist as a navigable index if it is split. Each row needs a synthetic case in which the report identifies the listed decision point and evidence gap. A mixed target must apply all relevant rows without duplicating findings.

| Target | Decision point |
| --- | --- |
| Codex | What can a skill, plugin or hook read and run under the effective configuration? |
| OpenCode | Which plugin events receive session data or modify permissions? |
| OpenChamber | Which frontend and server components exchange data, and who can reach them? |
| Claude Code | What can a hook or MCP integration do outside an explicit skill invocation? |
| MCP servers | Which tools, transport bindings, identities, scopes and approval boundaries are effective? |
| GitHub projects | Does the delivered artifact correspond to reviewed code, workflows and dependency versions? |
| Browser extensions | Which origins, storage and authenticated contexts are accessible? |
| AI inference engines | Which downloads, listeners, remote fallbacks and telemetry paths are enabled? |
| Docker and containers | Which mounts, network interfaces, privileges and image identities affect the decision? |

### Phase 2.1.5 · Audit modes

**M01.** Standard is the default when no mode is supplied. Every mode obeys the same evidence and permission rules. Quick and Standard exclude runtime testing. Deep and Delta require separate explicit authorization for any runtime testing.

| Mode | Required scope | Example acceptance case |
| --- | --- | --- |
| Quick | Identify target, permissions, high-impact entry points, obvious telemetry, direct dependencies and artifact availability. State omitted work. | A short source-only review with an unavailable binary recommends the next verification step and withholds deployment approval. |
| Standard | Review relevant source paths, direct dependencies, effective permissions, egress and installation artifacts. Record important transitive gaps. | With no mode specified, produce the full evidence ledger and justify each decision. Flag any unresolved dependency risk. |
| Deep | Expand to transitive dependencies, history, build provenance, artifacts and optional behavior. Document independent runtime evidence only if authorized. | A missing build step stays visible as a gap. No target execution occurs without separate approval. |
| Delta | Require an identifiable previous review, comparable scope and pinned old and new artifacts or explicit gaps. Compare permissions, dependencies, endpoints, hooks, telemetry and changed assumptions. Revisit affected paths. | Report an added permission and removed dependency. Show carried-forward limitations. Missing, stale or incompatible evidence triggers a fresh Standard review or an explicit request for the missing baseline. |

## 5. Reporting and decisions for phase 2.1.6

**R01.** Start with a short decision, decisive evidence, confidence, coverage, blockers and next action. Use separate personal and enterprise decisions when both are in scope. Explain any difference with a concrete change in access or policy. Rate security, privacy, supply-chain and operational risk independently using Critical, High, Medium, Low or Unknown. Use High, Medium or Low for confidence. Do not average away critical findings.

**R02.** Assign a stable identifier to each finding. Include severity, confidence, evidence location, observation or capability, preconditions, impact, mitigation, residual risk and verification status. Keep allegations distinct from unverified claims. Show exclusions and source-to-artifact status in every mode.

**R03.** Produce Markdown and versioned JSON from the same assessment. Provide a report schema, a dependency-free validation command and a comparison command. Reject missing required fields, unsupported versions and contradictory verdicts. Compare equivalent fixtures in both outputs for decision, findings, risk and coverage parity. Render PDF only through an available host when requested.

Apply the following examples in order. A confirmed rejection condition overrides incomplete evidence.

| Evidence in the test fixture | Expected decision |
| --- | --- |
| Confirmed malicious behavior or an unmitigated critical risk, even with other unknowns | Reject |
| Unverifiable executable, unknown deployment privileges or inaccessible material paths block the requested deployment | Insufficient evidence |
| A defined, isolated pilot has adequate evidence and enforceable controls, while wider use would exceed that scope | Pilot with controls |
| The exact delivered artifact, privileges and material paths have been verified and residual risk is acceptable for the stated scope | Approve for scoped use |

If the evidence cannot justify any other outcome, select Insufficient evidence. A limited review may document reassuring observations without authorizing deployment. A heuristic match alone cannot justify a finding of malicious behavior.

## 6. Verification and release

| Phase | Acceptance evidence required before completion |
| --- | --- |
| 2.1.7 · Regression tests | Retain the four existing tests and add tests for C01–C05, F-001–F-005, E01–E03, P01, M01 and R01–R03. Run Windows and Ubuntu CI on Python 3.10, 3.11 and a current supported version with read-only permissions. Record skipped cases. A skipped platform-specific test cannot count as a pass on the required platform. |
| 2.1.8 · Independent review | Have a reviewer assess synthetic cases without the expected answers. Reconcile results against the decision table. Record scope, evidence, false positives and unresolved issues. Sample a skill with hooks, an agent workflow, specification tooling, an application and an inference engine at pinned revisions. Use static review by default. |
| 2.1.9 · Release preparation | Resolve all five findings with tests. Recheck compatibility, privacy and exclusions. Update version declarations, changelog, migration and rollback guidance. Generate checksums over final release bytes. Verify all covered entries and explain exclusions. Inspect the built package against the reviewed commit. Preserve the previous version for recovery. |
| 2.1.9 · Publication and installation | Obtain maintainer approval before publication. Keep the pull request, merge, tag, release and installation as separate recorded steps. Confirm the downloaded payload against the reviewed release. Validate discovery and rollback on each authorized host independently. |

Track ChatGPT, Codex CLI, OpenCode, OpenChamber and Claude Code individually. Record each tested host version, installation route, discovery result and any limitations. Label untested combinations explicitly. Keep host-managed UI files separate from the portable package unless deliberately added and reviewed.

**Phase boundary.** Phase 2.1.1 changes only the specification and historical inventory. Start phase 2.1.2 with synthetic regression cases for the two filesystem requirements. Follow the repository contribution policy before implementation and use private reporting channels for sensitive details. Leave the historical inventory, installed copies and release metadata untouched during development.
