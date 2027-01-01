#include "aegis/hash_db.hpp"

#include <fstream>
#include <algorithm>
#include <cctype>

namespace aegis {

bool is_valid_sha256(const std::string& value) noexcept {
    if (value.size() != 64) return false;
    return std::all_of(value.begin(), value.end(), [](unsigned char c) {
        return std::isxdigit(c) != 0;
    });
}

bool HashDatabase::load(const std::filesystem::path& file, std::wstring& error) {
    entries_.clear();
    std::ifstream input(file, std::ios::binary);
    if (!input) {
        error = L"Cannot open hash database: " + file.wstring();
        return false;
    }

    std::string line;
    std::size_t line_number = 0;
    while (std::getline(input, line)) {
        ++line_number;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const auto first = line.find_first_not_of(" \t");
        if (first == std::string::npos || line[first] == '#') continue;

        const auto separator = line.find_first_of("\t ,", first);
        const std::string hash = line.substr(first, separator == std::string::npos
                                                       ? std::string::npos
                                                       : separator - first);
        if (!is_valid_sha256(hash)) {
            error = L"Invalid SHA-256 at database line " + std::to_wstring(line_number);
            entries_.clear();
            return false;
        }

        std::string label = "Unclassified threat";
        if (separator != std::string::npos) {
            const auto label_start = line.find_first_not_of(" \t,", separator);
            if (label_start != std::string::npos) {
                label = line.substr(label_start);
                while (!label.empty() && (label.back() == '\r' || label.back() == ' ' || label.back() == '\t')) {
                    label.pop_back();
                }
            }
        }

        std::string normalized = hash;
        std::transform(normalized.begin(), normalized.end(), normalized.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        entries_[normalized] = std::move(label);
    }

    if (input.bad()) {
        error = L"I/O error while reading hash database.";
        entries_.clear();
        return false;
    }
    return true;
}

std::optional<std::string> HashDatabase::lookup(const std::string& sha256) const {
    std::string normalized = sha256;
    std::transform(normalized.begin(), normalized.end(), normalized.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    const auto found = entries_.find(normalized);
    if (found == entries_.end()) return std::nullopt;
    return found->second;
}

} // namespace aegis
