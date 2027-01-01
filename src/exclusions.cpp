#include "aegis/exclusions.hpp"

#include "path_util.hpp"

#include <windows.h>

#include <fstream>
#include <limits>
#include <system_error>

namespace aegis {
namespace {

constexpr std::size_t kMaxExclusionsFileBytes = 1024U * 1024U;

bool trim_line(std::string& line) {
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) {
        line.pop_back();
    }
    std::size_t start = 0;
    while (start < line.size() && (line[start] == ' ' || line[start] == '\t')) ++start;
    if (start > 0) line.erase(0, start);
    return !line.empty();
}

bool utf8_to_wide(const std::string& value, std::wstring& output) {
    output.clear();
    if (value.empty()) return true;
    if (value.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) return false;
    const int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                                           static_cast<int>(value.size()), nullptr, 0);
    if (needed <= 0) return false;
    output.resize(static_cast<std::size_t>(needed));
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                               static_cast<int>(value.size()), output.data(), needed) > 0;
}

bool is_same_or_child_normalized(const std::wstring& child, const std::wstring& root) {
    if (child.empty() || root.empty() || child.size() < root.size()) return false;
    if (root.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) return false;
    if (CompareStringOrdinal(child.data(), static_cast<int>(root.size()),
                             root.data(), static_cast<int>(root.size()), TRUE) != CSTR_EQUAL) {
        return false;
    }
    if (child.size() == root.size()) return true;
    if (root.back() == L'\\' || root.back() == L'/') return true;
    const wchar_t next = child[root.size()];
    return next == L'\\' || next == L'/';
}

} // namespace

bool is_path_excluded(const std::filesystem::path& path,
                      const std::vector<std::filesystem::path>& rules) {
    if (path.empty() || rules.empty()) return false;
    // Normalize the candidate once, then compare it against every rule.
    const std::wstring child = detail::normalized_comparison_path(path);
    if (child.empty()) return false;
    for (const auto& rule : rules) {
        if (rule.empty()) continue;
        const std::wstring root = detail::normalized_comparison_path(rule);
        if (is_same_or_child_normalized(child, root)) return true;
    }
    return false;
}

bool load_exclusions(const std::filesystem::path& path,
                     std::vector<std::filesystem::path>& rules,
                     std::wstring& error) {
    error.clear();
    try {
        std::ifstream input(path, std::ios::binary);
        if (!input) {
            error = L"Cannot open exclusions file: " + path.wstring();
            return false;
        }
        std::string content;
        char buffer[4096];
        while (input) {
            input.read(buffer, sizeof(buffer));
            const std::streamsize got = input.gcount();
            if (got > 0) {
                if (content.size() + static_cast<std::size_t>(got) > kMaxExclusionsFileBytes) {
                    error = L"Exclusions file is too large (limit 1 MB): " + path.wstring();
                    return false;
                }
                content.append(buffer, static_cast<std::size_t>(got));
            }
        }
        if (input.bad()) {
            error = L"Failed while reading exclusions file: " + path.wstring();
            return false;
        }
        if (content.size() >= 3 && static_cast<unsigned char>(content[0]) == 0xEF &&
            static_cast<unsigned char>(content[1]) == 0xBB &&
            static_cast<unsigned char>(content[2]) == 0xBF) {
            content.erase(0, 3);
        }

        std::vector<std::filesystem::path> loaded;
        std::size_t line_number = 0;
        std::size_t position = 0;
        while (position <= content.size()) {
            const std::size_t newline = content.find('\n', position);
            std::string line = content.substr(
                position, newline == std::string::npos ? std::string::npos : newline - position);
            position = newline == std::string::npos ? content.size() + 1 : newline + 1;
            ++line_number;
            if (!trim_line(line)) continue;
            if (line.front() == '#') continue;

            std::wstring wide;
            if (!utf8_to_wide(line, wide)) {
                error = L"Exclusions file line " + std::to_wstring(line_number) +
                        L" is not valid UTF-8.";
                return false;
            }
            if (wide.find(L'*') != std::wstring::npos || wide.find(L'?') != std::wstring::npos) {
                error = L"Exclusions file line " + std::to_wstring(line_number) +
                        L" uses wildcards; only absolute paths are supported: " + wide;
                return false;
            }
            std::wstring normalized = detail::normalized_comparison_path(std::filesystem::path(wide));
            const std::filesystem::path candidate(normalized);
            if (normalized.empty() || !candidate.is_absolute() || candidate.root_name().empty()) {
                error = L"Exclusions file line " + std::to_wstring(line_number) +
                        L" is not an absolute path: " + wide;
                return false;
            }
            if (candidate == candidate.root_path() || candidate.parent_path().empty()) {
                error = L"Exclusions file line " + std::to_wstring(line_number) +
                        L" would exclude an entire drive or share: " + wide;
                return false;
            }
            loaded.push_back(std::filesystem::path(normalized));
        }
        rules = std::move(loaded);
        return true;
    } catch (const std::exception& exception) {
        error = L"Unexpected error while loading exclusions: ";
        error += std::wstring(exception.what(), exception.what() + std::char_traits<char>::length(exception.what()));
        return false;
    } catch (...) {
        error = L"Unknown error while loading exclusions.";
        return false;
    }
}

} // namespace aegis
