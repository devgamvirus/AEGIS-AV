#include "aegis/report.hpp"

#include "aegis/signature.hpp"

#include <windows.h>

#include <exception>
#include <fstream>
#include <limits>

namespace aegis {
namespace {

std::string path_to_utf8(const std::wstring& value) {
    if (value.empty()) return {};
    if (value.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        return "<path-too-long-to-encode>";
    }
    const int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                                           static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return "<path-encoding-failed>";
    std::string output(static_cast<std::size_t>(needed), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                            static_cast<int>(value.size()), output.data(), needed, nullptr, nullptr) <= 0) {
        return "<path-encoding-failed>";
    }
    return output;
}

std::string json_string(const std::string& value) {
    return "\"" + json_escape_utf8(value) + "\"";
}

std::string json_string_array(const std::vector<std::string>& values) {
    std::string output = "[";
    for (std::size_t index = 0; index < values.size(); ++index) {
        if (index != 0) output += ',';
        output += json_string(values[index]);
    }
    output += ']';
    return output;
}

std::string serialize_result(const ScanResult& item) {
    std::string json = "{\"path\":" + json_string(path_to_utf8(item.path.wstring())) +
        ",\"sha256\":" + json_string(item.sha256) +
        ",\"verdict\":" + json_string(item.verdict) +
        ",\"detail\":" + json_string(item.detail) +
        ",\"hash_database_label\":" + json_string(item.hash_database_label) +
        ",\"skipped\":" + (item.skipped ? "true" : "false") +
        ",\"excluded\":" + (item.verdict == "excluded" ? "true" : "false") +
        ",\"transient_error\":" + (item.transient_error ? "true" : "false") +
        ",\"yara_match\":" + (item.yara_match ? "true" : "false") +
        ",\"yara_rules\":" + json_string_array(item.yara_rules) +
        ",\"pe\":" + (item.pe.is_pe ? "true" : "false") +
        ",\"pe_64bit\":" + (item.pe.is_64_bit ? "true" : "false") +
        ",\"pe_section_count\":" + std::to_string(item.pe.section_count) +
        ",\"pe_entry_point_rva\":" + std::to_string(item.pe.entry_point_rva) +
        ",\"pe_overlay_bytes\":" + std::to_string(item.pe.overlay_bytes) +
        ",\"pe_heuristic_score\":" + std::to_string(item.pe.heuristic_score) +
        ",\"pe_high_entropy_sections\":" + std::to_string(item.pe.high_entropy_sections) +
        ",\"pe_suspicious_import_count\":" + std::to_string(item.pe.suspicious_import_count) +
        ",\"pe_max_section_entropy\":" + std::to_string(item.pe.max_section_entropy) +
        ",\"pe_observations\":" + json_string_array(item.pe.observations) +
        ",\"authenticode\":" + json_string(to_string(item.signature_status)) +
        ",\"signature_detail\":" + json_string(item.signature_detail) +
        ",\"quarantined\":" + (item.quarantined ? "true" : "false") +
        ",\"quarantine_path\":" + json_string(path_to_utf8(item.quarantine_path.wstring())) +
        "}\n";
    return json;
}

} // namespace

std::string json_escape_utf8(const std::string& value) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string output;
    output.reserve(value.size() + 8);
    const std::size_t size = value.size();
    std::size_t index = 0;
    while (index < size) {
        const unsigned char ch = static_cast<unsigned char>(value[index]);
        if (ch < 0x80) {
            switch (ch) {
            case '"': output += "\\\""; break;
            case '\\': output += "\\\\"; break;
            case '\b': output += "\\b"; break;
            case '\f': output += "\\f"; break;
            case '\n': output += "\\n"; break;
            case '\r': output += "\\r"; break;
            case '\t': output += "\\t"; break;
            default:
                if (ch < 0x20) {
                    output += "\\u00";
                    output.push_back(kHex[(ch >> 4) & 0x0F]);
                    output.push_back(kHex[ch & 0x0F]);
                } else {
                    output.push_back(static_cast<char>(ch));
                }
            }
            ++index;
            continue;
        }

        // Validate multi-byte UTF-8 so the report is always valid JSON text even
        // if a detail string arrived in a legacy ANSI code page. Invalid bytes
        // are replaced with U+FFFD instead of being copied verbatim.
        std::size_t length = 0;
        unsigned int code_point = 0;
        if ((ch & 0xE0U) == 0xC0U) {
            length = 2;
            code_point = ch & 0x1FU;
        } else if ((ch & 0xF0U) == 0xE0U) {
            length = 3;
            code_point = ch & 0x0FU;
        } else if ((ch & 0xF8U) == 0xF0U) {
            length = 4;
            code_point = ch & 0x07U;
        }
        bool valid = length != 0 && index + length <= size;
        if (valid) {
            for (std::size_t offset = 1; offset < length; ++offset) {
                const unsigned char continuation = static_cast<unsigned char>(value[index + offset]);
                if ((continuation & 0xC0U) != 0x80U) {
                    valid = false;
                    break;
                }
                code_point = (code_point << 6) | (continuation & 0x3FU);
            }
        }
        if (valid) {
            if ((length == 2 && code_point < 0x80U) ||
                (length == 3 && code_point < 0x800U) ||
                (length == 4 && code_point < 0x10000U) ||
                code_point > 0x10FFFFU ||
                (code_point >= 0xD800U && code_point <= 0xDFFFU)) {
                valid = false;
            }
        }
        if (valid) {
            output.append(value, index, length);
            index += length;
        } else {
            output += "\xEF\xBF\xBD";
            ++index;
        }
    }
    return output;
}

bool write_jsonl_report(const std::filesystem::path& path,
                        const ScanSummary& summary,
                        std::wstring& error) {
    error.clear();
    try {
        std::ofstream output(path, std::ios::binary | std::ios::trunc);
        if (!output) {
            error = L"Cannot create report file: " + path.wstring();
            return false;
        }
        for (const auto& item : summary.results) {
            const std::string json = serialize_result(item);
            output.write(json.data(), static_cast<std::streamsize>(json.size()));
            if (!output) {
                error = L"Failed while writing report file: " + path.wstring();
                return false;
            }
        }
        output.flush();
        if (!output) {
            error = L"Failed while flushing report file: " + path.wstring();
            return false;
        }
        return true;
    } catch (const std::exception& exception) {
        error = L"Unexpected error while writing report file: ";
        error += std::wstring(exception.what(), exception.what() + std::char_traits<char>::length(exception.what()));
        return false;
    }
}

} // namespace aegis
