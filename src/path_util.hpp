#pragma once

#include <windows.h>

#include <filesystem>
#include <limits>
#include <string>
#include <system_error>

namespace aegis::detail {

inline bool is_reparse_point(const std::filesystem::path& path) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

inline std::wstring normalized_comparison_path(const std::filesystem::path& path) {
    std::error_code canonical_error;
    std::filesystem::path result = std::filesystem::weakly_canonical(path, canonical_error);
    if (canonical_error) {
        std::error_code absolute_error;
        result = std::filesystem::absolute(path, absolute_error);
        if (absolute_error) result = path;
        result = result.lexically_normal();
    }
    std::wstring text = result.wstring();
    while (text.size() > 3 && (text.back() == L'\\' || text.back() == L'/')) text.pop_back();
    return text;
}

inline bool is_same_or_child_path(const std::filesystem::path& candidate,
                                  const std::filesystem::path& parent) {
    if (candidate.empty() || parent.empty()) return false;
    const std::wstring child = normalized_comparison_path(candidate);
    const std::wstring root = normalized_comparison_path(parent);
    if (root.empty() || child.size() < root.size()) return false;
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

} // namespace aegis::detail
