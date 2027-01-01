#pragma once

#include <atomic>
#include <filesystem>
#include <string>
#include <vector>

namespace aegis {

enum class SignatureStatus {
    NotApplicable,
    Valid,
    NotSigned,
    Invalid,
    VerificationError
};

// DPAPI scope of the vault master key. CurrentUser is the default for
// interactive quarantines and is bound to the Windows user account. LocalMachine
// is intended for vaults written by the LocalSystem protection service so that
// elevated administrators can restore those items; it is only as strong as the
// NTFS ACL on the vault and key file.
enum class VaultKeyScope {
    CurrentUser,
    LocalMachine
};

struct PeInfo {
    bool is_pe{false};
    bool is_64_bit{false};
    unsigned int section_count{0};
    unsigned int entry_point_rva{0};
    unsigned long long overlay_bytes{0};
    unsigned int heuristic_score{0};
    unsigned int high_entropy_sections{0};
    unsigned int suspicious_import_count{0};
    double max_section_entropy{0.0};
    std::vector<std::string> observations;
};

struct ScanOptions {
    std::filesystem::path target;
    std::filesystem::path hash_database;
    std::filesystem::path quarantine_directory;
    std::filesystem::path yara_executable;
    std::filesystem::path yara_rules;
    std::filesystem::path report_path;
    bool quarantine_matches{false};
    // Absolute file or directory paths that must not be scanned. Matching files
    // and directory subtrees are reported with verdict "excluded" (or skipped
    // silently in directory enumeration when the directory itself matches).
    std::vector<std::filesystem::path> excluded_paths;
    // DPAPI scope used when a new vault key is created for quarantine.
    VaultKeyScope vault_key_scope{VaultKeyScope::CurrentUser};
    unsigned long long max_file_size_bytes{512ULL * 1024ULL * 1024ULL};
    // Optional cooperative cancellation. The scanner checks it between files
    // and the hasher checks it between read chunks. It is never a detection.
    const std::atomic_bool* cancel{nullptr};
};

struct ScanResult {
    std::filesystem::path path;
    std::string sha256;
    std::string verdict{"scan_error"};
    std::string detail;
    std::string hash_database_label;
    bool yara_match{false};
    std::vector<std::string> yara_rules;
    PeInfo pe;
    SignatureStatus signature_status{SignatureStatus::NotApplicable};
    std::string signature_detail;
    bool quarantined{false};
    std::filesystem::path quarantine_path;
    bool skipped{false};
    // True when the failure is likely caused by a transient condition such as a
    // file being written, renamed, or locked by another process during the scan.
    // The folder monitor retries these before reporting them.
    bool transient_error{false};
};

} // namespace aegis
