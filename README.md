# AEGIS AV 0.5.0

AEGIS AV is a Windows x64 **user-mode** file scanner with a native Win32 desktop interface, a command-line scanner, a folder monitor, transactional encrypted quarantine with verified restore, path exclusions, and a daily scheduled scan registered through Windows Task Scheduler. It is an independent project and is not registered as a Windows Security Center antivirus provider.

> **User Mode only.** The folder monitor is a notification scanner. It does **not** block file creation or execution, does **not** intercept malware before another process can open a file, and is **not** a kernel minifilter, driver, or real-time protection engine. See [Security boundaries and known limitations](#security-boundaries-and-known-limitations).

## What's new in 0.5.0

- **Encrypted quarantine vault (schema 2).** Quarantined files are stored encrypted with **AES-256-CBC** (PKCS#7 padding, random 16-byte IV per file) and authenticated with **HMAC-SHA256** (encrypt-then-MAC over magic + IV + ciphertext). The 32-byte master key lives in `<vault>\.aegis_vault_key`, protected with Windows **DPAPI** (`CurrentUser` scope). New files use the magic `AEGISQ2\n`; the metadata sidecar records `"schema":2`, the encryption name, size, timestamps and attributes, and is itself authenticated with an HMAC (`metadata_mac`). Legacy schema-1 plain `.qtn` items remain restorable.
- **Restore preserves metadata.** On schema-2 restore the original **creation time, last-write time, last-access time and file attributes** (hidden, system, archive, not-content-indexed, etc.) are re-applied after the restored bytes are verified. Failures to re-apply metadata are reported as warnings and do not roll back a verified restore.
- **Path exclusions.** `config\exclusions.txt` (or `--exclusions <file>`) lists absolute files or directories that must not be scanned. Wildcards, relative paths and drive/UNC roots are rejected. A malformed file is a hard error (CLI exit 2; GUI aborts the scan). Excluded files are never opened or hashed and are reported with verdict `excluded`; excluded directories are skipped silently during walks, and scanning an excluded path directly reports one `excluded` result without descending. `--no-exclusions` and the "no exclusions" mode ignore the default file. The folder monitor ignores excluded paths for initial scans and live events.
- **Daily scheduled scan.** `aegis.exe schedule install|status|remove` registers a per-user daily Task Scheduler task through `schtasks.exe` (XML definition, `InteractiveToken`, `LeastPrivilege`, runs only while the user is logged on). The task runs `aegis.exe scan "<folder>" --report "<report>" [--quarantine --quarantine-dir <dir>] [--db <db>]`.
- **GUI restore.** New **"Restaurar arquivo..."** button opens a file picker for a `.qtn`/`.qtn.json` in the local quarantine and restores it on a worker thread with the usual status/log messages. The GUI loads the default exclusions file and shows `Excluídos` in the summary.
- **JSONL report.** Every line now includes `"excluded": true|false` (24 fields).
- **Version.** `AEGIS AV 0.5.0` in CMake, `include/aegis/version.hpp`, CLI, GUI, docs and package.

## Detection engine

- SHA-256 hashing through Windows CNG (`BCrypt*`), streaming with a heap buffer, cooperative cancellation, and a post-hash check that the file did not change while being hashed (size, timestamps, file identity).
- Local SHA-256 threat database with validated 64-character hexadecimal indicators (`config\threats.sha256`). **The shipped database contains no indicators** — only comments. Do not add fabricated hashes; use feeds whose provenance, licensing, integrity, and update policy you have checked.
- Bounded PE32/PE32+ parsing: DOS/PE/COFF/optional headers, section table, RVA-to-file mapping, entry-point validation, alignment and overlap checks, raw-range and overlay checks, sampled section entropy, packer-name indicators, and bounded import-table inspection (32-bit and 64-bit thunks, ordinal handling, max descriptors/thunks/name lengths).
- Correlated import heuristics for process-memory manipulation and network-download-plus-execution patterns. Heuristics produce a review score only (`suspicious` at 40/100); they **never** trigger quarantine or count as detections.
- Authenticode verification through `WinVerifyTrust` using cached revocation data only (no network round-trip during scans).
- Optional external YARA CLI invocation (not bundled). If YARA is configured but fails, the file is reported as `analysis_incomplete`, not clean.
- Quarantine is **opt-in** and applies only to confirmed SHA-256 database matches and configured YARA matches.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `malicious` | Exact SHA-256 match in the configured local database (confirmed detection). |
| `yara_match` | One or more configured YARA rules matched (confirmed detection). |
| `suspicious` | PE heuristic review score reached 40/100. Manual review recommended; not confirmed malware; never auto-quarantined. |
| `analysis_incomplete` | Analysis needed for a clean verdict (currently YARA) was configured but failed. Treated as an error. |
| `no_detection` | None of the configured checks matched. This is not proof that a file is safe. |
| `excluded` | Path matched a configured exclusion rule; the file was **not** opened, hashed or scanned. |
| `skipped` | File was outside the configured size limit, is a reparse point, or the scan was cancelled. |
| `scan_error` | The file could not be opened, read, or changed while being scanned. `transient_error` marks likely temporary conditions. |
| `watch_status` / `watch_warning` | Monitor status line / monitor condition that may require a manual full scan (e.g. notification buffer overflow). |

Excluded results are counted separately (`excluded=N` in the CLI summary) and are **not** counted as scanned or skipped. The folder monitor silently ignores excluded paths (it never emits `excluded` records).

## Start the desktop application

```powershell
.\build\Release\aegis_gui.exe
```

- **Analisar pasta** — one-time scan of the selected folder.
- **Monitorar pasta** — initial scan, then continuous monitoring of the selected tree. **Parar** requests stop and reports when the task has actually ended.
- **Abrir quarentena** — opens the local `quarantine` folder.
- **Restaurar arquivo...** — pick a `.qtn` or `.qtn.json` from the local quarantine and restore it to its original path (same verification and protections as `aegis.exe restore`).
- **Quarentena automática (hash exato / YARA)** — off by default. When enabled, only confirmed SHA-256 database matches and configured YARA matches are moved to quarantine. `suspicious` results are never moved automatically.
- The default exclusions file (`config\exclusions.txt` next to the executable, if present) is loaded for scans and monitoring; a malformed file aborts the operation with an error.

The output pane shows each result with verdict, path, SHA-256, heuristic review details, quarantine path, and warnings. The status line shows whether the monitor is active and the summary counters when a scan finishes (including `excluídos`).

Closing the window while a scan, monitor or restore is running requests stop, waits for the worker to finish, and then exits; worker threads never touch Win32 controls directly (all UI updates use `PostMessage`).

## Command-line usage

```powershell
.\build\Release\aegis.exe version
.\build\Release\aegis.exe hash .\samples\sample.exe
.\build\Release\aegis.exe scan .\samples\sample.exe
.\build\Release\aegis.exe scan C:\Users\Public\Downloads --report .\scan-report.jsonl
.\build\Release\aegis.exe scan C:\Users\Public\Downloads --db .\config\threats.sha256 --quarantine --quarantine-dir C:\AegisQuarantine
.\build\Release\aegis.exe scan C:\Users\Public\Downloads --exclusions .\config\exclusions.txt
.\build\Release\aegis.exe scan C:\Users\Public\Downloads --no-exclusions
.\build\Release\aegis.exe restore C:\AegisQuarantine\<guid>.qtn
.\build\Release\aegis.exe restore C:\AegisQuarantine\<guid>.qtn.json
.\build\Release\aegis.exe schedule install --folder C:\Users\Public\Downloads --time 03:00
.\build\Release\aegis.exe schedule status
.\build\Release\aegis.exe schedule remove
```

Options for `scan`:

| Option | Meaning |
| --- | --- |
| `--db <file>` | SHA-256 database (default: `config\threats.sha256` next to the executable). |
| `--max-mb <number>` | Maximum file size to hash (default: 512). Larger files are reported as `skipped`. |
| `--yara-bin <yara.exe>` | Optional YARA CLI executable (must be combined with `--yara-rules`). |
| `--yara-rules <file>` | YARA rules file. |
| `--quarantine` | Quarantine confirmed SHA-256 database and YARA matches (never heuristics). |
| `--quarantine-dir <dir>` | Quarantine directory (default: `quarantine` next to the executable). |
| `--report <file.jsonl>` | Write one UTF-8 JSON object per scanned item (LF line endings). |
| `--exclusions <file>` | Path exclusion rules file. Default: `config\exclusions.txt` next to the executable, if present. |
| `--no-exclusions` | Do not load any exclusion rules (cannot be combined with `--exclusions`). |

Options for `schedule install`:

| Option | Meaning |
| --- | --- |
| `--folder <dir>` | Folder to scan daily (required; must exist). |
| `--time <HH:MM>` | Local time of day, 24-hour format (default `03:00`). |
| `--report <file.jsonl>` | Report path (default `%LOCALAPPDATA%\AEGIS AV\scheduled-scan.jsonl`). |
| `--db <file>` | SHA-256 database for the scheduled scan. |
| `--quarantine-dir <dir>` | Quarantine directory used by the scheduled scan. |
| `--no-quarantine` | Scheduled scan reports detections without quarantining. |
| `--task-name <name>` | Task Scheduler name (default `AEGIS AV Scheduled Scan`; letters, digits, spaces, `_`, `-`, `.`, max 120 chars). |

`schedule status` and `schedule remove` accept `--task-name <name>`; `status` exits 0 if the task exists and 2 if it does not. `schedule install` uses `schtasks.exe /Create /TN <name> /XML <temp file> /F` with a daily trigger, `LogonType InteractiveToken`, `RunLevel LeastPrivilege`, `MultipleInstancesPolicy IgnoreNew`, `StartWhenAvailable true` and a 4-hour execution limit. It runs only while the user is logged on and does not require administrator rights for a per-user task.

Exit codes: `0` = no detections and no errors (or command succeeded), `10` = confirmed detections, `2` = runtime error (including `analysis_incomplete`, malformed exclusions, missing database, failed restore, absent task), `64` = invalid command line or invalid schedule arguments.

The JSONL report contains one object per result with `path`, `sha256`, `verdict`, `detail`, `hash_database_label`, `skipped`, `excluded`, `transient_error`, `yara_match`, `yara_rules`, `pe`, `pe_64bit`, `pe_section_count`, `pe_entry_point_rva`, `pe_overlay_bytes`, `pe_heuristic_score`, `pe_high_entropy_sections`, `pe_suspicious_import_count`, `pe_max_section_entropy`, `pe_observations`, `authenticode`, `signature_detail`, `quarantined`, and `quarantine_path`.

## Path exclusions — format and semantics

- One **absolute** file or directory path per line, UTF-8 (a leading BOM is ignored). Blank lines and lines whose first non-space character is `#` are ignored; surrounding spaces/tabs are trimmed.
- Wildcards (`*`, `?`), relative paths, drive roots (`C:\`) and UNC roots are rejected. The whole file load fails with an error and the caller's previous rule set is left unchanged.
- Matching is normalized and case-insensitive; a rule matches the exact path or any child path (boundary-aware: `C:\x\skip` does not match `C:\x\skip2`).
- A directory rule excludes the entire subtree during directory walks (children are never opened or reported). A file rule reports the file as `excluded` during a directory walk. When the scan target itself is excluded, a single `excluded` result is emitted and nothing beneath it is visited.
- The exclusions file is **security-sensitive configuration**: anyone who can edit it can hide files from scans. Protect its permissions.

## Folder monitor — how it works

1. **Initial scan** of the target tree (reparse points are not followed; the configured quarantine directory and configured exclusion paths are excluded — excluded records are not emitted by the monitor). Results stream to the callback as they complete.
2. **Notifications** through `ReadDirectoryChangesW` with `FILE_FLAG_OVERLAPPED`, a manual reset event, and two alternating 64 KB buffers. Completion is obtained exclusively through `GetOverlappedResult` after the event is signalled; the event is never set by hand.
3. **Pending queue with dedup**: create/modify/rename-in events are keyed by normalized path; repeated events for the same file reset its debounce timer and generation counter.
4. **Worker thread**: waits for a 180 ms quiet period, takes two size/last-write samples 140 ms apart, and only scans when they match (so files still being written are not hashed mid-write). Hashes are never computed on the notification pump thread.
5. **Retries**: transient failures (locked file, sharing violation, file changed mid-hash) are retried up to 5 attempts with exponential backoff (≈150 ms → 1.2 s). A file that stays locked produces a `scan_error`, never a clean result.
6. **Reconciliation**: every 1 s, and immediately after a buffer overflow, the tree is enumerated for metadata only. Files whose size/last-write differ from the last scanned state are queued; unchanged files are never re-hashed.
7. **Cancellation and shutdown**: setting `stop_requested` or `ScanOptions::cancel` cancels in-flight hashing between chunks, drains the pending read with `CancelIoEx` + `GetOverlappedResult`, joins the worker and reconciler threads, and returns promptly.
8. **Exclusions**: the quarantine directory subtree, configured exclusion paths, and reparse points (symlinks/junctions) are never scanned or followed; excluded paths produce no monitor records.

## Quarantine vault v2 (encrypted) and transaction

```
<vault>\
  .aegis_vault_key  DPAPI-protected 32-byte master key (created once, kept permanently)
  <guid>.qtn        AEGISQ2\n | 16-byte IV | AES-256-CBC(PKCS#7) ciphertext | 32-byte HMAC-SHA256 tag
  <guid>.qtn.json   {"schema":2,"original_path":...,"sha256":...,"reason":...,"size":...,
                     "quarantined_at_utc":...,"encryption":"aes-256-cbc-hmac-sha256",
                     "created_time_utc":...,"last_write_time_utc":...,"last_access_time_utc":...,
                     "attributes":...,"metadata_mac":"..."}
```

- **Keys:** the vault key file is a random 32-byte master key encrypted with DPAPI (`CryptProtectData`, `CurrentUser`, entropy `AEGIS-AV-vault-key-v1`). Encryption and MAC keys are derived from it with HMAC-SHA256 using domain-separation labels (`aegis-vault-key-enc-v1`, `aegis-vault-key-mac-v1`). The key file is written with `MOVEFILE_WRITE_THROUGH` and is created before the source is opened, so a failed quarantine attempt does not delete it.
- **Encryption:** each item gets a fresh 16-byte random IV from `BCryptGenRandom`; the tag covers magic, IV and ciphertext (encrypt-then-MAC) and is compared in constant time. Ciphertext is streamed in 64 KB chunks, so large files are not loaded into memory.
- **Metadata authentication:** the schema-2 sidecar body is authenticated with HMAC-SHA256 (`metadata_mac`), so `original_path`, timestamps, attributes and size cannot be altered to redirect or alter a restore.
- **Legacy items:** schema-1 plain `.qtn` files and sidecars made by 0.4.0 are still accepted by `restore_quarantined_file` (plain copy, SHA-256 verified, no encryption, no timestamp restoration). The schema defaults to 1 when absent. Unknown schemas or unknown encryption names are rejected.

`quarantine_file()` performs, in order:

1. Validates the expected SHA-256, the source (regular file, not a directory, not a reparse point, not inside the vault, not in a protected Windows location: Windows directory, `Program Files`, `Program Files (x86)`, `ProgramData`), and the vault directory (creates it with a protected DACL — SYSTEM, Administrators and Owner full control — when new; refuses a vault that is a file or reparse point).
2. Loads or creates the DPAPI vault key.
3. Opens the source with `GENERIC_READ | DELETE`, `FILE_SHARE_READ` only (no `FILE_SHARE_DELETE`), and `FILE_FLAG_OPEN_REPARSE_POINT`, which prevents the original from being renamed or replaced while it is being quarantined. Records the source's timestamps and attributes.
4. Streams the source into `<guid>.qtn.tmp`, hashing the plaintext with SHA-256 and writing the encrypted chunks (AES-256-CBC) through the HMAC, flushes, and checks the byte count and digest against what was scanned. It then appends the HMAC tag.
5. Reads `<guid>.qtn.tmp` back from disk, verifies the HMAC tag, decrypts it, and verifies the plaintext SHA-256 against the expected hash.
6. Builds the schema-2 metadata sidecar with `metadata_mac`, writes `<guid>.qtn.json.tmp`, flushes, renames both files with `MOVEFILE_WRITE_THROUGH`, and reads the metadata back byte-for-byte.
7. Only after all of the above, marks the original for deletion through its open handle (`SetFileInformationByHandle`, `FileDispositionInfo`) and verifies it is gone.
8. On any failure before step 7 completes, everything created in the vault is deleted (the key file excepted) and the original is left in place.

`restore_quarantined_file()` (or `aegis.exe restore <guid>.qtn|.qtn.json`, or the GUI **Restaurar arquivo...** button):

- For schema 2: loads the DPAPI vault key, verifies the sidecar HMAC, verifies the vault HMAC tag while decrypting to a temporary file, checks the plaintext SHA-256 and size, refuses protected system destinations and existing files (no overwrite), copies the verified plaintext to the original path with `CREATE_NEW`, flushes, re-hashes the restored file, and only then removes the vault copy and sidecar. After removal, the original creation/last-write/last-access times and attributes are re-applied; failures here are reported as warnings with `ok = true`.
- For schema 1: same as 0.4.0 — validates sidecar and SHA-256, verifies the vault copy, restores with `CREATE_NEW`, verifies, removes vault copy and sidecar.
- If the vault copy cannot be removed, the restored file is deleted again and the restore is reported as rolled back. If only the sidecar cannot be removed, the file stays restored (`ok = true`) and the failure is reported in `error` as a warning.

Limitations of quarantine/restore: alternate data streams (other than the default stream) and NTFS ACLs are **not** preserved; **losing or deleting `.aegis_vault_key` makes existing encrypted items unrestorable** (the key is DPAPI-bound to the Windows user account that created it, so copying the vault to another user/machine does not allow restore); the DPAPI key protects the vault at rest against other users and offline copies, **not** against malware running as the same logged-on user; restoring requires the original parent directory to be writable (it is created if missing); files in protected Windows locations are never quarantined or restored automatically and must be handled manually; conflicts caused by a legitimate application dropping a new file at the original path are resolved by refusing to overwrite.

## Build and test

Requirements: Windows 10/11 x64, Visual Studio 2022 or newer (tested with Visual Studio 18 Build Tools / MSVC 19.52 and Windows SDK 10.0.26100), and CMake 3.25+.

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The Visual Studio generator is multi-config: always pass `-C Release` to `ctest`.

Compiler options: `/W4 /permissive- /EHsc /utf-8 /sdl /guard:cf /GS /Zc:__cplusplus`; linker: `/DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /guard:cf`. No warning is suppressed.

Outputs:

- `build\Release\aegis.exe` — CLI (`scan`, `hash`, `restore`, `schedule`, `version`).
- `build\Release\aegis_gui.exe` — desktop interface.
- `build\Release\aegis_tests.exe` — core tests (SHA-256, hash DB, verdicts, PE32/PE32+, malformed/truncated/overflowing PE, entropy, Unicode, directory rules, path exclusions, scheduled-scan builders, JSONL report; optional real YARA CLI when `AEGIS_TEST_YARA_BIN` is set).
- `build\Release\aegis_watcher_tests.exe` — monitor integration tests (initial scan, new/modified/renamed files, duplicate events, locked file, slowly written file, quarantine exclusion, path exclusions, Unicode, cancellation, shutdown).
- `build\Release\aegis_quarantine_tests.exe` — quarantine/restore tests (move/restore, encrypted format, unique IV, wrong hash, metadata failure, vault-verification failure, recovery, locked file, invalid directory, reparse points, restore protections, tamper detection, missing key, metadata authentication, legacy schema 1, protected system locations, Unicode).

`config\` and `rules\` are copied next to the executables after build.

## Security boundaries and known limitations

- **Not a replacement for Microsoft Defender or commercial EDR.** No kernel minifilter, no pre-execution blocking, no process/memory/network behavior monitoring, no cloud reputation, no tamper protection, no privileged service, no Security Center registration, no automatic updates, no embedded libyara, no sandbox and no rollback. These require administrator rights, a WDK/signed driver, a privileged service, or external infrastructure that this user-mode build does not have.
- **The monitor is reactive, not preventive.** It observes `ReadDirectoryChangesW` notifications in user mode; a malicious file can execute before, or without, being scanned. Files created and deleted faster than the pipeline can miss the scan window; a periodic reconciliation pass reduces but does not eliminate this. The monitor stops when the process exits.
- **Reparse points are never followed**, so content behind junctions/symlinks is not scanned via that path.
- **`config\threats.sha256` ships empty** (comments only). Without indicators the only confirmed detections are YARA matches (external CLI required).
- **YARA CLI is not bundled.** The automated suite exercises the failure path always and a real `yara64.exe` CLI only when `AEGIS_TEST_YARA_BIN` is set; the 0.5.0 verification also ran a real YARA 4.6.0 CLI end-to-end against the EICAR test rule.
- **`config\exclusions.txt` ships with comments only.** Exclusions are security-sensitive; excluded files are not scanned and can hide threats if the file is tampered with.
- **Authenticode checks use cached revocation data only**; results describe signature validity, not file safety.
- **Quarantine/restore does not preserve alternate data streams or ACLs** (timestamps and attributes are preserved for schema-2 items).
- **Vault key is DPAPI CurrentUser**: losing `.aegis_vault_key` makes existing encrypted items unrestorable; the vault is not protected against malware running as the same user.
- **Scheduled task runs only while the user is logged on** (`InteractiveToken`, `LeastPrivilege`). If the machine is off or the user is logged out at the scheduled time, `StartWhenAvailable` runs it at the next opportunity after logon. The scheduled scan is a plain `aegis.exe scan` invocation with the configured options; it does not add new detection capabilities.
- **Large directory trees** cause a 1 s metadata reconciliation walk; this is metadata I/O, not hashing, but can be noticeable on slow or network volumes.
- **GUI restore uses a file picker**, not an in-app list of quarantine items; the user selects a `.qtn` or `.qtn.json` from the local quarantine folder.
- **Encrypted (EFS) or in-use executables** may fail to open and are reported as `scan_error`.

## Repository layout

```text
.
|-- CMakeLists.txt       CMake project, targets, compiler hardening, and tests
|-- include/aegis/       Public interfaces and result types
|-- src/                 Engine modules, CLI, and Win32 GUI
|-- tests/               Core, watcher, and quarantine test executables
|-- config/              Hash database and path exclusions
|-- rules/yara/          YARA rules
|-- docs/                Documentation index, release reports, and history
|-- build/               Local CMake output; generated and git-ignored
|-- CHANGELOG.md         Release history
`-- README.md            Overview, usage, build, and security limitations
```

See [the documentation index](docs/README.md) for release reports and archived project notes. Keep generated build output out of source control; configure it locally with the commands above.
