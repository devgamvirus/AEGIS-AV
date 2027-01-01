#pragma once

#include "aegis/hash_db.hpp"
#include "aegis/types.hpp"

#include <functional>
#include <vector>

namespace aegis {

using ScanCallback = std::function<void(const ScanResult&)>;

struct ScanSummary {
    unsigned long long scanned{0};
    unsigned long long skipped{0};
    unsigned long long errors{0};
    // Confirmed findings only: SHA-256 database hits and YARA matches.
    unsigned long long detections{0};
    // Heuristic review scores. These are not confirmed malware.
    unsigned long long suspicious{0};
    unsigned long long quarantined{0};
    // Files or subtrees skipped because they match a configured path exclusion.
    // Excluded items are not scanned and not counted as scanned or skipped.
    unsigned long long excluded{0};
    std::vector<ScanResult> results;
};

bool load_hash_database(const std::filesystem::path& path,
                        HashDatabase& database,
                        std::wstring& error);

ScanSummary scan_target(const ScanOptions& options,
                        const HashDatabase& database,
                        const ScanCallback& callback = {});

} // namespace aegis
