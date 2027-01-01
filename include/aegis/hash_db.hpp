#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <unordered_map>

namespace aegis {

class HashDatabase {
public:
    bool load(const std::filesystem::path& file, std::wstring& error);
    [[nodiscard]] std::optional<std::string> lookup(const std::string& sha256) const;
    [[nodiscard]] std::size_t size() const noexcept { return entries_.size(); }

private:
    std::unordered_map<std::string, std::string> entries_;
};

bool is_valid_sha256(const std::string& value) noexcept;

} // namespace aegis
