#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace aegis {

// Loads path exclusions from a UTF-8 text file:
//   - one absolute file or directory path per line;
//   - blank lines and lines whose first non-space character is '#' are ignored;
//   - a UTF-8 BOM at the start of the file is ignored;
//   - wildcards ('*', '?'), relative paths and drive/UNC roots are rejected.
// On failure, returns false and fills `error`; `rules` is left unchanged.
// Exclusions suppress scanning of matching files and subtrees. Treat the
// exclusions file as security-sensitive configuration: anyone who can edit it
// can hide files from scans.
bool load_exclusions(const std::filesystem::path& path,
                     std::vector<std::filesystem::path>& rules,
                     std::wstring& error);

// True when `path` equals an excluded path or is inside an excluded directory
// (normalized, case-insensitive).
bool is_path_excluded(const std::filesystem::path& path,
                      const std::vector<std::filesystem::path>& rules);

} // namespace aegis
