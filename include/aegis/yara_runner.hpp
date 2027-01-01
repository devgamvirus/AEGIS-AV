#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace aegis {

struct YaraResult {
    bool ok{false};
    bool matched{false};
    std::vector<std::string> rule_names;
    std::wstring error;
};

YaraResult run_yara_cli(const std::filesystem::path& yara_executable,
                        const std::filesystem::path& rules,
                        const std::filesystem::path& target,
                        unsigned int timeout_seconds = 15);

} // namespace aegis
