#pragma once

#include "aegis/scanner.hpp"

#include <filesystem>
#include <string>

namespace aegis {

// Escapes a UTF-8 string for use inside a JSON string literal. Bytes >= 0x20
// are preserved so valid UTF-8 sequences remain intact.
std::string json_escape_utf8(const std::string& value);

// Writes one JSON object per scanned item (JSON Lines, UTF-8, LF line endings).
// Returns false and fills `error` if the report file cannot be created or written.
bool write_jsonl_report(const std::filesystem::path& path,
                        const ScanSummary& summary,
                        std::wstring& error);

} // namespace aegis
