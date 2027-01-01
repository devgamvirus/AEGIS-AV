#pragma once

#include "aegis/types.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace aegis {

struct QuarantineResult {
    bool ok{false};
    std::filesystem::path destination;
    std::wstring error;
};

struct RestoreResult {
    bool ok{false};
    std::filesystem::path restored_path;
    std::wstring error;
};

// Optional fault injection for tests only. Production callers never pass hooks.
struct QuarantineTestHooks {
    bool fail_vault_verify{false};
    bool fail_metadata_write{false};
};

// One item discovered in a quarantine vault by list_quarantine_items(). All
// string fields come from the sidecar metadata; restore still authenticates the
// metadata and the encrypted payload before trusting them.
struct QuarantineItem {
    std::filesystem::path vault_file;     // <guid>.qtn
    std::filesystem::path metadata_file;  // <guid>.qtn.json (may not exist)
    std::filesystem::path original_path;
    std::string sha256;
    std::string reason;
    std::string quarantined_at_utc;
    std::string encryption;
    unsigned long long size{0};
    unsigned int schema{0};
    bool has_metadata{false};
    bool metadata_valid{false};
};

// Transactional quarantine (schema 2, encrypted at rest):
//   1. Validates the expected SHA-256, the source path (regular file, not a
//      reparse point, not inside the vault, not in a protected Windows location)
//      and the vault directory (created with a protected DACL when new).
//   2. Loads (or creates on first use) the vault key: 32 random bytes stored in
//      `<vault>\.aegis_vault_key`, protected with DPAPI. New key files start
//      with the header "AEGISKEY2\n" and a scope byte ('U' CurrentUser or 'M'
//      LocalMachine); legacy raw DPAPI blobs (pre-0.6) are read as CurrentUser.
//      `key_scope` is used only when a new key file is created; an existing key
//      is always read with the scope recorded in its header. Payload encryption
//      uses AES-256-CBC with a random IV and an encrypt-then-MAC HMAC-SHA256 tag
//      over header + ciphertext. A CurrentUser key protects against offline
//      access to a copied vault or access by other Windows users; it does not
//      protect against malware running as the same user, which can call DPAPI
//      too. A LocalMachine key is intended for the LocalSystem service vault and
//      relies on the vault's NTFS DACL (SYSTEM/Administrators/Owner).
//   3. Opens the source with DELETE access and without FILE_SHARE_DELETE so the
//      original cannot be renamed/replaced while it is being quarantined.
//   4. Streams the source into a uniquely named temporary vault file, encrypting
//      and hashing SHA-256 on the plaintext in the same pass.
//   5. Re-reads and verifies the stored copy from disk: HMAC, decryption,
//      SHA-256 and plaintext size.
//   6. Writes, flushes and reads back a JSON metadata sidecar (schema 2) with
//      the original path, SHA-256, reason, plaintext size, quarantine timestamp,
//      encryption algorithm, original timestamps/attributes and a metadata HMAC.
//   7. Finalizes vault + sidecar, and only then deletes the original through the
//      already-open handle (SetFileInformationByHandle/FileDispositionInfo).
// Any failure before step 7 completes rolls the vault back and leaves the
// original untouched. The original is never deleted unless the stored copy and
// its metadata were verified first.
// Heuristic suspicion must not be passed here; callers quarantine only
// confirmed SHA-256 database or YARA matches.
QuarantineResult quarantine_file(const std::filesystem::path& source,
                                 const std::filesystem::path& quarantine_directory,
                                 const std::string& sha256,
                                 const std::string& reason,
                                 VaultKeyScope key_scope = VaultKeyScope::CurrentUser);

// Same as quarantine_file(), with test-only fault injection hooks.
QuarantineResult quarantine_file_for_test(const std::filesystem::path& source,
                                          const std::filesystem::path& quarantine_directory,
                                          const std::string& sha256,
                                          const std::string& reason,
                                          const QuarantineTestHooks& hooks,
                                          VaultKeyScope key_scope = VaultKeyScope::CurrentUser);

// Restores one quarantined item using its .qtn.json sidecar. Either the .qtn
// path or its .json sidecar path may be supplied. Supports schema 2 (encrypted,
// authenticated; HMAC, SHA-256 and size are verified before the destination is
// touched) and legacy schema 1 (plain, hash-verified). Refuses to overwrite an
// existing destination and refuses protected Windows system locations. The
// restored bytes are verified against the recorded SHA-256 before the vault
// copy is removed. For schema 2, the recorded original timestamps and file
// attributes are re-applied; failures to re-apply them are reported in `error`
// as warnings while `ok` remains true. If the vault copy cannot be removed the
// restored file is deleted again and the restore fails. The DPAPI scope of the
// vault key is detected from the key file header.
RestoreResult restore_quarantined_file(const std::filesystem::path& quarantined_file);

// Lists the .qtn items in a quarantine vault directory by reading their JSON
// sidecars (no decryption is performed and no key is required). A vault
// directory that does not exist yields success with zero items; a path that
// exists but is not a regular directory or is a reparse point is an error.
// Items with missing or malformed metadata are still listed (has_metadata /
// metadata_valid flags) so that a damaged vault stays visible. Results are
// sorted by quarantined_at_utc descending, then by vault file name.
bool list_quarantine_items(const std::filesystem::path& quarantine_directory,
                           std::vector<QuarantineItem>& items,
                           std::wstring& error);

} // namespace aegis
