# Changelog

All notable changes to AEGIS AV. Only implemented behaviour is listed; planned or unimplemented features are marked as such.

## 0.5.0

### Added
- **Encrypted quarantine vault v2 (`src/quarantine_win.cpp`, `include/aegis/quarantine.hpp`).** Files are encrypted at rest with AES-256-CBC (PKCS#7 padding, random 16-byte IV per item, 64 KB streaming chunks) and authenticated with HMAC-SHA256 (encrypt-then-MAC over magic + IV + ciphertext, constant-time compare). New vault magic `AEGISQ2\n`. The 32-byte master key is stored in `<vault>\.aegis_vault_key` protected by DPAPI `CurrentUser` (entropy `AEGIS-AV-vault-key-v1`); encryption and MAC keys are derived with HMAC-SHA256 labels `aegis-vault-key-enc-v1` / `aegis-vault-key-mac-v1`. The stored `.qtn` is verified by HMAC, decrypted, and its plaintext SHA-256 checked against the expected hash before metadata is written; any failure rolls the vault back (the key file is kept).
- **Schema-2 metadata sidecar.** Records `schema`, `original_path`, `sha256`, `reason`, `size`, `quarantined_at_utc`, `encryption: "aes-256-cbc-hmac-sha256"`, `created_time_utc`, `last_write_time_utc`, `last_access_time_utc`, `attributes`, and an HMAC-SHA256 `metadata_mac` over the sidecar body. Restore verifies the sidecar HMAC before trusting any field (path redirect attempts are rejected). Legacy schema-1 plain `.qtn` + sidecar files remain restorable; unknown schemas or encryption names are rejected.
- **Metadata preservation on restore.** For schema-2 items, creation/last-write/last-access times and file attributes captured at quarantine time are re-applied after the restored bytes are verified. Re-apply failures are reported as warnings (`ok = true`); rollback semantics of 0.4.0 are kept.
- **Path exclusions (`include/aegis/exclusions.hpp`, `src/exclusions.cpp`).** `load_exclusions` / `is_path_excluded`: one absolute file or directory per line, UTF-8 with optional BOM, `#` comments, blank lines ignored, spaces/tabs trimmed; wildcards, relative paths, drive/UNC roots rejected; failed load leaves rules unchanged. Case-insensitive normalized matching (exact or child, boundary-aware). Scanner: excluded files produce verdict `excluded` with empty SHA-256 and are never opened; excluded directories are skipped silently during walks; an excluded scan target emits one `excluded` result and visits nothing. `ScanSummary.excluded` and JSONL `"excluded"` added. Watcher: excluded paths are ignored in snapshots, pending events and initial scans (excluded items never surface as monitor records).
- **CLI options `--exclusions <file>` / `--no-exclusions`.** Default exclusions file is `config\exclusions.txt` next to the executable when present. Malformed file → exit 2; mutually exclusive flags or missing value → exit 64. GUI loads the same default file and aborts with an error if it is malformed. `config\exclusions.txt` ships with comments only documenting the format.
- **Scheduled scan (`include/aegis/schedule.hpp`, `src/schedule.cpp`).** Pure builders: `is_valid_daily_time`, `is_valid_task_name`, `quote_windows_argument`, `xml_escape`, `build_scan_action_arguments`, `build_scheduled_task_xml` (Task Scheduler 1.4 XML: daily trigger at `StartBoundary`, `DaysInterval 1`, `LogonType InteractiveToken`, `RunLevel LeastPrivilege`, `MultipleInstancesPolicy IgnoreNew`, `StartWhenAvailable true`, `ExecutionTimeLimit PT4H`). CLI `aegis.exe schedule install --folder <dir> [--time HH:MM] [--report <file>] [--db <file>] [--quarantine-dir <dir>] [--no-quarantine] [--task-name <name>]`, `schedule status`, `schedule remove`. Install writes a UTF-16 BOM XML temp file and calls `schtasks.exe /Create /TN <name> /XML <file> /F`; status uses `/Query`; remove uses `/Delete /F`. Default task name `AEGIS AV Scheduled Scan`, default time `03:00`, default report `%LOCALAPPDATA%\AEGIS AV\scheduled-scan.jsonl`, quarantine enabled by default.
- **GUI restore.** New `Restaurar arquivo...` button (with hint label) opens `GetOpenFileNameW` filtered to `*.qtn` starting in `<exe>\quarantine`, then runs `restore_quarantined_file` on a worker thread and reports through the existing log/status/done messages. Summary includes `Excluídos`. Links `comdlg32`.
- **Tests.** `aegis_tests` expanded to 203 checks (211 with `AEGIS_TEST_YARA_BIN` set): exclusions parsing/matching/scanner behavior, schedule builders and XML, JSONL `excluded` field, optional real YARA CLI section (skipped unless `AEGIS_TEST_YARA_BIN` points to a real `yara64.exe`; not bundled). `aegis_watcher_tests` gained a path-exclusions scenario (11 total). `aegis_quarantine_tests` rewritten/expanded to 198 checks in 17 scenarios: encrypted format/magic/size, unique IV for identical files, tamper detection (magic/ciphertext/tag), missing vault key, metadata HMAC authentication, legacy schema-1 plain restore, timestamp/attribute preservation, 0-byte and large multi-chunk round trips.

### Changed
- `ScanResult`/JSONL report adds `excluded` (24 fields per line); `ScanSummary` adds `excluded`; `ScanOptions` adds `excluded_paths`.
- CLI help/usage updated; `aegis.exe version` reports `AEGIS AV 0.5.0`; CMake and `include/aegis/version.hpp` bumped to 0.5.0.
- README, CHANGELOG and `docs/RELATORIO-0.5.0.md` updated for 0.5.0.

### Not included / still planned
- No kernel mode, minifilter, callbacks, ELAM, PPL, ETW-Ti, eBPF, sandbox or rollback.
- No real-time process/memory/network protection, cloud reputation, automatic signature/rule updates, privileged service, tamper protection or Security Center registration.
- No embedded libyara; YARA CLI remains optional and external.
- `config\threats.sha256` still ships without indicators.
- No quarantine browser list in the GUI (restore uses a file picker); no ACL/alternate-data-stream preservation; no vault key rotation/recovery; no wildcard or environment-variable expansion in exclusions; no scheduled scan UI in the GUI.
- Kernel-level pre-execution blocking, ETW-Ti, driver signing, service/Security Center integration, sandboxing and rollback remain out of scope for a non-elevated user-mode build and are not faked.

## 0.4.0

### Fixed
- **Folder monitor stopped after the first notification (root cause).** `ReadDirectoryChangesW` can return `TRUE` while the overlapped read is still pending. The old code then called `SetEvent` manually, the pump woke before completion, `GetOverlappedResult(..., FALSE)` failed with `ERROR_IO_INCOMPLETE (996)`, and the monitor exited without scanning newly created files (intermittent test failures). Completion is now taken only from the system-signalled event and `GetOverlappedResult`; the event is never set by hand.
- **Monitor rewrite (`src/watcher_win.cpp`, `include/aegis/watcher.hpp`).**
  - Notification pump no longer hashes files: a worker thread performs debounced scans, so event intake is never blocked.
  - Pending-file queue with per-path dedup, debounce (180 ms), two-sample stability gate (140 ms) so files still being written are not hashed mid-write, and generation counters to re-scan files modified during a scan.
  - Bounded retries (5 attempts, exponential backoff 300 ms → 1.2 s) for transient errors such as locked files or files changing mid-hash; a file that stays locked ends as `scan_error`, never as `no_detection`.
  - Metadata reconciliation every 1 s and immediately after buffer overflow; unchanged files are not re-hashed.
  - Controlled handling of `ERROR_NOTIFY_ENUM_DIR` and zero-byte completions (buffer overflow) with a `watch_warning` and reconciliation.
  - Ordered shutdown: `stop_requested` or `ScanOptions::cancel` aborts in-flight hashing, cancels the pending read with `CancelIoEx`, drains it with `GetOverlappedResult`, and joins all helper threads. No detached or abandoned threads.
  - Reparse points are not followed; the quarantine directory subtree (and a watch target inside it) is excluded; reparse-point targets are rejected.
  - All debug `[watcher-debug]` / `[test-debug]` prints removed.
- **Transactional quarantine (`src/quarantine_win.cpp`).** Replaced the direct move-then-verify flow with: validate source/hash/vault → open source with `DELETE` access, `FILE_SHARE_READ` only and `FILE_FLAG_OPEN_REPARSE_POINT` → stream copy into `<guid>.qtn.tmp` while hashing → verify stored copy from disk → write, flush, rename with `MOVEFILE_WRITE_THROUGH` and read back the JSON sidecar → delete the original only through the already-open handle (`FileDispositionInfo`) and confirm removal. Any earlier failure rolls back every created file and leaves the original untouched.
  - New vault directories get a protected DACL (SYSTEM/Administrators/Owner); a vault that is a file or reparse point is rejected.
  - Refuses automated quarantine of files in protected Windows locations (Windows directory, `Program Files`, `Program Files (x86)`, `ProgramData`), files inside the vault, directories, reparse points, and malformed expected hashes.
- **Restore implemented (`restore_quarantined_file`, `aegis.exe restore`).** Validates the sidecar and SHA-256, refuses protected system destinations and existing files (no overwrite), verifies the vault copy, restores with `CREATE_NEW`, verifies the restored bytes, and only then removes the vault copy and sidecar; rolls back on failure.
- **Verdict classification (`src/scanner.cpp`).** `suspicious` (heuristic), `malicious`/`yara_match` (confirmed), `analysis_incomplete` (configured YARA failed), `skipped` (size/cancel/reparse), and `scan_error` are counted separately. Heuristic suspicion never quarantines. `skipped` files no longer count as scanned.
- **`src/scanner.cpp` did not compile in the original repository state** because `scan_one_file` was called before its declaration; the function was also reorganized with exception guards (`bad_alloc`, `std::exception`, `...`) around per-file and whole-target scans. Callback exceptions no longer abort a scan.
- **GUI (`src/gui_win32.cpp`).** Worker threads catch all exceptions; thread-creation failures are reported and UI state restored; closing while busy waits for the worker before destroying the window; queued `PostMessage` string payloads are freed on failure and when the window is destroyed; buttons/status stay consistent; title and version come from `include/aegis/version.hpp`; summary and status show scanned, confirmed detections, suspicious, ignored, errors and quarantined; monitor warnings are shown as `[AVISO DO MONITOR]`.
- **CLI (`src/main.cpp`).** Version from `version.hpp`; `restore` command added; strict option validation (unknown options, missing values, `--yara-bin`/`--yara-rules` must pair, positive `--max-mb`); top-level exception handling; exit codes 0/10/2/64; UTF-8 console output; JSONL report moved to `src/report.cpp` with new fields and UTF-8-safe escaping.
- **YARA runner.** Child process now receives an explicit `NUL` stdin handle so it also works when AEGIS runs as a GUI-subsystem process without a console.
- **Version consistency.** `CMakeLists.txt` (`project(VERSION 0.4.0)`), `include/aegis/version.hpp`, CLI, GUI, README, CHANGELOG and docs all report 0.4.0; a `static_assert` fails the build if the header and CMake versions diverge.

### Added
- `include/aegis/report.hpp`, `src/report.cpp`: JSONL report writer and UTF-8 JSON escaping.
- `src/path_util.hpp`: shared path/reparse-point helpers used by scanner, watcher and quarantine.
- `aegis_quarantine_tests` (CTest): move/restore, integrity, wrong/malformed hash, metadata failure, vault-verification failure, recovery after failure, locked source, invalid vault direction, reparse points (junction vault, symlink source when permitted), restore protections (no overwrite, tampered vault, malformed metadata, invalid extension), protected system locations, Unicode paths. Faults are injected through `quarantine_file_for_test` hooks, which production code never uses.
- Expanded `aegis_tests`: SHA-256 vectors (abc, empty, size limit, cancellation), hash database validation, confirmed-vs-heuristic verdicts, YARA failure → `analysis_incomplete`, oversized file → `skipped`, PE32 and PE32+ valid files, import tables for both, truncated/malformed PE at each header stage, invalid offsets, 32-bit overflow fields, unterminated import descriptors, low/high entropy, packer-name weighting, Unicode paths, quarantine-subtree exclusion during directory scans, throwing callback.
- Expanded `aegis_watcher_tests`: initial scan + new file, modified file, renamed file (including quick create-then-rename), burst of duplicate events coalesced into one scan, locked file error then recovery after unlock, slowly written file scanned once with complete content, quarantine directory excluded, Unicode paths, cancellation during initial scan, prompt shutdown during active monitoring.
- Build hardening flags applied to all targets including tests: `/W4 /permissive- /EHsc /utf-8 /sdl /guard:cf /GS /Zc:__cplusplus`, `/DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /guard:cf`.

### Changed
- Monitor reconciliation interval changed from 250 ms to 1 s because notifications now drive detection; reconciliation is a metadata-only fallback.
- `ScanResult` gained `transient_error`; `ScanSummary` gained `suspicious` and `quarantined`.
- README rewritten for 0.4.0 with honest implemented/limitation sections.
- Added `docs/RELATORIO-0.4.0.md` with the full 0.4.0 report.

### Not included / still planned
- No kernel mode, minifilter, callbacks, ELAM, PPL, ETW-Ti, eBPF, sandbox or rollback. The monitor is User Mode and does not block execution.
- No real-time protection, cloud reputation, automatic signature/rule updates, scheduled scans, service, or Security Center registration.
- No YARA engine embedded; YARA CLI is optional and external.
- `config\threats.sha256` still ships without indicators.
- GUI restore, quarantine encryption/compression, preservation of timestamps/ACLs/alternate data streams, and whitelisting/exclusions UI are not implemented.

## 0.3.3 (internal diagnostic build, not released)
- Added temporary watcher diagnostics to investigate the new-file detection failure. Superseded by 0.4.0.

## 0.3.2
- Run metadata reconciliation independently of ReadDirectoryChangesW event timeouts.
- Reconcile every 250 ms so continuous notification delivery cannot starve new-file detection.

## 0.3.1
- Added metadata reconciliation fallback for folder monitoring.
