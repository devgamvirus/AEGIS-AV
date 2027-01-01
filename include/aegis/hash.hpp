#pragma once

#include <atomic>
#include <filesystem>
#include <string>

namespace aegis {

struct HashResult {
    bool ok{false};
    std::string sha256;
    std::wstring error;
};

HashResult calculate_sha256(const std::filesystem::path& file,
                            unsigned long long max_bytes,
                            const std::atomic_bool* cancel = nullptr);

} // namespace aegis
