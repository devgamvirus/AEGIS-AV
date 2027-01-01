#include "aegis/pe_analyzer.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <fstream>
#include <limits>
#include <string>
#include <unordered_set>
#include <vector>

namespace aegis {
namespace {

constexpr std::size_t kMaxHeaderRead = 2U * 1024U * 1024U;
constexpr std::size_t kMaxEntropySample = 256U * 1024U;
constexpr std::size_t kMaxImportDescriptors = 256;
constexpr std::size_t kMaxThunksPerDescriptor = 4096;
constexpr std::size_t kMaxTotalThunks = 8192;
constexpr std::size_t kMaxImportName = 128;

struct Section {
    std::string name;
    std::uint32_t virtual_size{};
    std::uint32_t virtual_address{};
    std::uint32_t raw_size{};
    std::uint32_t raw_pointer{};
    std::uint32_t characteristics{};
};

bool read_u16(const std::vector<unsigned char>& data, std::size_t offset, std::uint16_t& value) {
    if (offset > data.size() || data.size() - offset < 2) return false;
    value = static_cast<std::uint16_t>(data[offset]) |
            static_cast<std::uint16_t>(static_cast<std::uint16_t>(data[offset + 1]) << 8);
    return true;
}

bool read_u32(const std::vector<unsigned char>& data, std::size_t offset, std::uint32_t& value) {
    if (offset > data.size() || data.size() - offset < 4) return false;
    value = static_cast<std::uint32_t>(data[offset]) |
            (static_cast<std::uint32_t>(data[offset + 1]) << 8) |
            (static_cast<std::uint32_t>(data[offset + 2]) << 16) |
            (static_cast<std::uint32_t>(data[offset + 3]) << 24);
    return true;
}

bool read_file_range(std::ifstream& input, std::uint64_t file_size,
                     std::uint64_t offset, unsigned char* output, std::size_t length) {
    if (length == 0) return true;
    if (offset > file_size || static_cast<std::uint64_t>(length) > file_size - offset ||
        offset > static_cast<std::uint64_t>(std::numeric_limits<std::streamoff>::max()) ||
        length > static_cast<std::size_t>(std::numeric_limits<std::streamsize>::max())) {
        return false;
    }
    input.clear();
    input.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    if (!input) return false;
    input.read(reinterpret_cast<char*>(output), static_cast<std::streamsize>(length));
    return input.gcount() == static_cast<std::streamsize>(length);
}

bool map_rva_to_offset(std::uint32_t rva, std::size_t length,
                       std::uint32_t size_of_headers,
                       const std::vector<Section>& sections,
                       std::uint64_t file_size,
                       std::uint64_t& offset) {
    if (rva < size_of_headers) {
        const std::uint64_t candidate = rva;
        if (candidate <= file_size && static_cast<std::uint64_t>(length) <= file_size - candidate) {
            offset = candidate;
            return true;
        }
        return false;
    }

    for (const Section& section : sections) {
        if (rva < section.virtual_address) continue;
        const std::uint64_t delta = static_cast<std::uint64_t>(rva) - section.virtual_address;
        if (delta >= section.raw_size) continue;
        if (static_cast<std::uint64_t>(length) >
            static_cast<std::uint64_t>(section.raw_size) - delta) {
            return false;
        }
        const std::uint64_t candidate = static_cast<std::uint64_t>(section.raw_pointer) + delta;
        if (candidate > file_size || static_cast<std::uint64_t>(length) > file_size - candidate) {
            return false;
        }
        offset = candidate;
        return true;
    }
    return false;
}

bool read_rva(std::ifstream& input, std::uint64_t file_size, std::uint32_t rva,
              unsigned char* output, std::size_t length, std::uint32_t size_of_headers,
              const std::vector<Section>& sections) {
    std::uint64_t offset = 0;
    return map_rva_to_offset(rva, length, size_of_headers, sections, file_size, offset) &&
           read_file_range(input, file_size, offset, output, length);
}

bool read_rva_string(std::ifstream& input, std::uint64_t file_size, std::uint32_t rva,
                     std::uint32_t size_of_headers, const std::vector<Section>& sections,
                     std::string& value) {
    value.clear();
    std::uint64_t offset = 0;
    std::size_t contiguous_available = 0;
    if (rva < size_of_headers) {
        offset = rva;
        contiguous_available = static_cast<std::size_t>(size_of_headers - rva);
    } else {
        bool mapped = false;
        for (const Section& section : sections) {
            if (rva < section.virtual_address) continue;
            const std::uint64_t delta = static_cast<std::uint64_t>(rva) - section.virtual_address;
            if (delta >= section.raw_size) continue;
            offset = static_cast<std::uint64_t>(section.raw_pointer) + delta;
            contiguous_available = static_cast<std::size_t>(section.raw_size - delta);
            mapped = true;
            break;
        }
        if (!mapped) return false;
    }
    if (offset >= file_size) return false;
    contiguous_available = std::min<std::size_t>(contiguous_available,
        static_cast<std::size_t>(std::min<std::uint64_t>(file_size - offset, kMaxImportName)));
    if (contiguous_available == 0) return false;

    std::vector<unsigned char> bytes(contiguous_available);
    if (!read_file_range(input, file_size, offset, bytes.data(), bytes.size())) return false;
    for (const unsigned char ch : bytes) {
        if (ch == 0) return !value.empty();
        if (ch < 0x20 || ch > 0x7E) return false;
        value.push_back(static_cast<char>(ch));
    }
    return false;
}

void add_observation(PeInfo& info, unsigned int score, std::string text) {
    info.heuristic_score = std::min(100U, info.heuristic_score + score);
    info.observations.push_back(std::move(text));
}

double calculate_entropy(const std::vector<unsigned char>& bytes) {
    if (bytes.empty()) return 0.0;
    std::array<std::uint64_t, 256> counts{};
    for (const unsigned char value : bytes) ++counts[value];
    const double total = static_cast<double>(bytes.size());
    double entropy = 0.0;
    for (const std::uint64_t count : counts) {
        if (count == 0) continue;
        const double probability = static_cast<double>(count) / total;
        entropy -= probability * std::log2(probability);
    }
    return entropy;
}

std::string lower_ascii(std::string value) {
    for (char& ch : value) {
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    }
    return value;
}

bool looks_like_packer_section(const std::string& raw_name) {
    const std::string name = lower_ascii(raw_name);
    return name == "upx0" || name == "upx1" || name == ".aspack" ||
           name == ".adata" || name == ".themida" || name == ".vmp0" ||
           name == ".vmp1" || name == ".packed";
}

bool is_power_of_two(std::uint32_t value) {
    return value != 0 && (value & (value - 1U)) == 0;
}

struct ImportSignals {
    std::unordered_set<std::string> names;
    unsigned int suspicious_count{};
    bool parsed{};
};

ImportSignals inspect_imports(std::ifstream& input, std::uint64_t file_size,
                              std::uint32_t import_rva, std::uint32_t import_size,
                              std::uint32_t size_of_headers,
                              const std::vector<Section>& sections,
                              bool is_64_bit) {
    ImportSignals result;
    if (import_rva == 0 || import_size < 20) return result;

    const std::size_t descriptor_limit = std::min<std::size_t>(
        kMaxImportDescriptors, static_cast<std::size_t>(import_size / 20U) + 1U);
    bool found_terminator = false;
    std::size_t total_thunks = 0;

    for (std::size_t descriptor_index = 0; descriptor_index < descriptor_limit; ++descriptor_index) {
        const std::uint64_t descriptor_rva64 = static_cast<std::uint64_t>(import_rva) + descriptor_index * 20ULL;
        if (descriptor_rva64 > std::numeric_limits<std::uint32_t>::max()) break;
        std::array<unsigned char, 20> descriptor{};
        if (!read_rva(input, file_size, static_cast<std::uint32_t>(descriptor_rva64),
                      descriptor.data(), descriptor.size(), size_of_headers, sections)) {
            break;
        }

        std::vector<unsigned char> descriptor_bytes(descriptor.begin(), descriptor.end());
        std::uint32_t original_first_thunk = 0;
        std::uint32_t name_rva = 0;
        std::uint32_t first_thunk = 0;
        if (!read_u32(descriptor_bytes, 0, original_first_thunk) ||
            !read_u32(descriptor_bytes, 12, name_rva) ||
            !read_u32(descriptor_bytes, 16, first_thunk)) {
            break;
        }
        if (original_first_thunk == 0 && name_rva == 0 && first_thunk == 0) {
            found_terminator = true;
            break;
        }
        if (name_rva == 0) continue;

        std::string module_name;
        if (!read_rva_string(input, file_size, name_rva, size_of_headers, sections, module_name) ||
            module_name.empty()) {
            continue;
        }

        const std::uint32_t thunk_rva = original_first_thunk != 0 ? original_first_thunk : first_thunk;
        if (thunk_rva == 0) continue;
        const std::size_t thunk_width = is_64_bit ? 8U : 4U;
        const std::uint64_t ordinal_mask = is_64_bit ? 0x8000000000000000ULL : 0x80000000ULL;

        for (std::size_t thunk_index = 0; thunk_index < kMaxThunksPerDescriptor &&
             total_thunks < kMaxTotalThunks; ++thunk_index, ++total_thunks) {
            const std::uint64_t thunk_rva64 = static_cast<std::uint64_t>(thunk_rva) + thunk_index * thunk_width;
            if (thunk_rva64 > std::numeric_limits<std::uint32_t>::max()) break;
            std::array<unsigned char, 8> thunk_bytes{};
            if (!read_rva(input, file_size, static_cast<std::uint32_t>(thunk_rva64),
                          thunk_bytes.data(), thunk_width, size_of_headers, sections)) {
                break;
            }
            std::uint64_t thunk_value = 0;
            for (std::size_t byte_index = 0; byte_index < thunk_width; ++byte_index) {
                thunk_value |= static_cast<std::uint64_t>(thunk_bytes[byte_index]) << (byte_index * 8U);
            }
            if (thunk_value == 0) break;
            if ((thunk_value & ordinal_mask) != 0 || thunk_value > std::numeric_limits<std::uint32_t>::max()) {
                continue;
            }

            const std::uint64_t import_name_rva64 = thunk_value + 2ULL;
            if (import_name_rva64 > std::numeric_limits<std::uint32_t>::max()) continue;
            std::string function_name;
            if (read_rva_string(input, file_size, static_cast<std::uint32_t>(import_name_rva64),
                                size_of_headers, sections, function_name)) {
                result.names.insert(std::move(function_name));
            }
        }
    }
    result.parsed = found_terminator;

    static const std::unordered_set<std::string> reviewed_apis{
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtWriteVirtualMemory",
        "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext", "OpenProcess",
        "URLDownloadToFileA", "URLDownloadToFileW", "WinHttpReadData", "InternetReadFile",
        "WinExec", "CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW"
    };
    for (const std::string& name : result.names) {
        if (reviewed_apis.contains(name)) ++result.suspicious_count;
    }
    return result;
}

} // namespace

PeInfo analyze_pe(const std::filesystem::path& file) {
    PeInfo info;
    std::error_code fs_error;
    const auto file_size_value = std::filesystem::file_size(file, fs_error);
    if (fs_error || file_size_value < 64) return info;
    const std::uint64_t file_size = static_cast<std::uint64_t>(file_size_value);

    const auto header_read_size = static_cast<std::size_t>(std::min<std::uint64_t>(file_size, kMaxHeaderRead));
    std::vector<unsigned char> data(header_read_size);
    std::ifstream input(file, std::ios::binary);
    if (!input || !read_file_range(input, file_size, 0, data.data(), data.size())) return info;
    if (data[0] != 'M' || data[1] != 'Z') return info;

    std::uint32_t pe_offset = 0;
    if (!read_u32(data, 0x3C, pe_offset) || pe_offset > kMaxHeaderRead ||
        pe_offset > data.size() || data.size() - pe_offset < 24) {
        info.observations.emplace_back("DOS header present, but PE header offset is invalid or outside the bounded header read.");
        return info;
    }
    if (data[pe_offset] != 'P' || data[pe_offset + 1] != 'E' ||
        data[pe_offset + 2] != 0 || data[pe_offset + 3] != 0) {
        info.observations.emplace_back("DOS MZ header found, but PE signature is missing.");
        return info;
    }

    const std::size_t coff = static_cast<std::size_t>(pe_offset) + 4;
    std::uint16_t section_count = 0;
    std::uint16_t optional_size = 0;
    if (!read_u16(data, coff + 2, section_count) || !read_u16(data, coff + 16, optional_size)) {
        info.observations.emplace_back("PE COFF header is truncated.");
        return info;
    }
    if (section_count == 0 || section_count > 96) {
        info.observations.emplace_back("PE section count is outside the supported validation range (1..96).");
        return info;
    }

    const std::size_t optional = coff + 20;
    if (optional > data.size() || optional_size < 64 || data.size() - optional < optional_size) {
        info.observations.emplace_back("PE optional header is truncated or malformed.");
        return info;
    }
    std::uint16_t magic = 0;
    if (!read_u16(data, optional, magic) || (magic != 0x10B && magic != 0x20B)) {
        info.observations.emplace_back("PE optional-header magic is not PE32 or PE32+.");
        return info;
    }
    const bool is_64_bit = magic == 0x20B;
    const std::uint16_t minimum_optional_size = is_64_bit ? 112 : 96;
    if (optional_size < minimum_optional_size) {
        info.observations.emplace_back("PE optional header is shorter than the minimum size for its format.");
        return info;
    }

    std::uint32_t entry_point = 0;
    std::uint32_t section_alignment = 0;
    std::uint32_t file_alignment = 0;
    std::uint32_t size_of_image = 0;
    std::uint32_t size_of_headers = 0;
    if (!read_u32(data, optional + 16, entry_point) ||
        !read_u32(data, optional + 32, section_alignment) ||
        !read_u32(data, optional + 36, file_alignment) ||
        !read_u32(data, optional + 56, size_of_image) ||
        !read_u32(data, optional + 60, size_of_headers)) {
        info.observations.emplace_back("Required PE optional-header fields are unavailable.");
        return info;
    }

    const std::size_t section_table = optional + optional_size;
    const std::size_t section_bytes = static_cast<std::size_t>(section_count) * 40U;
    if (section_table > data.size() || data.size() - section_table < section_bytes) {
        info.observations.emplace_back("PE section table is truncated or exceeds the bounded header read.");
        return info;
    }

    info.is_pe = true;
    info.is_64_bit = is_64_bit;
    info.section_count = section_count;
    info.entry_point_rva = entry_point;

    if (!is_power_of_two(section_alignment) || !is_power_of_two(file_alignment) ||
        file_alignment > 0x10000U ||
        (section_alignment < 0x1000U ? section_alignment != file_alignment : section_alignment < file_alignment)) {
        add_observation(info, 12, "PE section/file alignment values are unusual or inconsistent.");
    }
    if (size_of_image == 0 || (section_alignment != 0 && size_of_image % section_alignment != 0)) {
        add_observation(info, 8, "PE SizeOfImage is zero or not aligned to SectionAlignment.");
    }

    std::vector<Section> sections;
    sections.reserve(section_count);
    bool entry_point_in_executable_section = false;
    bool invalid_raw_range = false;
    bool writable_executable_section = false;
    bool packer_named_section = false;
    std::uint64_t maximum_raw_end = size_of_headers;

    for (std::size_t index = 0; index < section_count; ++index) {
        const std::size_t offset = section_table + index * 40U;
        Section section;
        for (std::size_t name_index = 0; name_index < 8; ++name_index) {
            const unsigned char ch = data[offset + name_index];
            if (ch == 0) break;
            if (ch >= 0x20 && ch <= 0x7E) section.name.push_back(static_cast<char>(ch));
            else section.name.push_back('?');
        }
        if (!read_u32(data, offset + 8, section.virtual_size) ||
            !read_u32(data, offset + 12, section.virtual_address) ||
            !read_u32(data, offset + 16, section.raw_size) ||
            !read_u32(data, offset + 20, section.raw_pointer) ||
            !read_u32(data, offset + 36, section.characteristics)) {
            add_observation(info, 30, "Section header contains unreadable fields.");
            invalid_raw_range = true;
            continue;
        }

        constexpr std::uint32_t kMemExecute = 0x20000000U;
        constexpr std::uint32_t kMemWrite = 0x80000000U;
        const bool executable = (section.characteristics & kMemExecute) != 0;
        const bool writable = (section.characteristics & kMemWrite) != 0;
        if (executable && writable) writable_executable_section = true;
        if (looks_like_packer_section(section.name)) packer_named_section = true;

        const std::uint64_t virtual_span = std::max(section.virtual_size, section.raw_size);
        const std::uint64_t virtual_end = static_cast<std::uint64_t>(section.virtual_address) + virtual_span;
        if (entry_point != 0 && executable && entry_point >= section.virtual_address &&
            static_cast<std::uint64_t>(entry_point) < virtual_end) {
            entry_point_in_executable_section = true;
        }

        const std::uint64_t raw_end = static_cast<std::uint64_t>(section.raw_pointer) + section.raw_size;
        if (section.raw_size != 0) {
            if (raw_end > file_size || raw_end < section.raw_pointer) {
                invalid_raw_range = true;
            } else {
                maximum_raw_end = std::max(maximum_raw_end, raw_end);
            }
        }
        sections.push_back(std::move(section));
    }

    if (entry_point == 0) {
        add_observation(info, 10, "PE entry point is zero.");
    } else if (!entry_point_in_executable_section) {
        add_observation(info, 25, "Entry point does not fall inside a section marked executable.");
    }
    if (writable_executable_section) {
        add_observation(info, 20, "At least one PE section is both writable and executable.");
    }
    if (invalid_raw_range) {
        add_observation(info, 35, "One or more section raw-data ranges exceed the file or are malformed.");
    }
    if (size_of_headers > file_size) {
        add_observation(info, 25, "PE SizeOfHeaders exceeds the physical file size.");
    }
    if (packer_named_section) {
        add_observation(info, 3, "A section name commonly associated with executable packers was found; this is a weak signal only.");
    }

    bool virtual_overlap_reported = false;
    bool raw_overlap_reported = false;
    for (std::size_t left = 0; left < sections.size(); ++left) {
        const Section& a = sections[left];
        const std::uint64_t a_virtual_end = static_cast<std::uint64_t>(a.virtual_address) +
            std::max(a.virtual_size, a.raw_size);
        const std::uint64_t a_raw_end = static_cast<std::uint64_t>(a.raw_pointer) + a.raw_size;
        for (std::size_t right = left + 1; right < sections.size(); ++right) {
            const Section& b = sections[right];
            const std::uint64_t b_virtual_end = static_cast<std::uint64_t>(b.virtual_address) +
                std::max(b.virtual_size, b.raw_size);
            const std::uint64_t b_raw_end = static_cast<std::uint64_t>(b.raw_pointer) + b.raw_size;
            if (!virtual_overlap_reported && a_virtual_end > a.virtual_address &&
                b_virtual_end > b.virtual_address && a.virtual_address < b_virtual_end &&
                b.virtual_address < a_virtual_end) {
                add_observation(info, 12, "PE section virtual ranges overlap.");
                virtual_overlap_reported = true;
            }
            if (!raw_overlap_reported && a.raw_size != 0 && b.raw_size != 0 &&
                a.raw_pointer < b_raw_end && b.raw_pointer < a_raw_end) {
                add_observation(info, 12, "PE section raw-data ranges overlap.");
                raw_overlap_reported = true;
            }
            if (virtual_overlap_reported && raw_overlap_reported) break;
        }
        if (virtual_overlap_reported && raw_overlap_reported) break;
    }

    std::vector<unsigned char> entropy_sample;
    entropy_sample.reserve(kMaxEntropySample);
    for (const Section& section : sections) {
        if (section.raw_size < 4096U) continue;
        const std::size_t sample_size = std::min<std::size_t>(section.raw_size, kMaxEntropySample);
        entropy_sample.resize(sample_size);
        if (!read_file_range(input, file_size, section.raw_pointer, entropy_sample.data(), sample_size)) continue;
        const double entropy = calculate_entropy(entropy_sample);
        info.max_section_entropy = std::max(info.max_section_entropy, entropy);
        if (entropy >= 7.20) ++info.high_entropy_sections;
    }
    if (info.high_entropy_sections != 0) {
        add_observation(info, info.high_entropy_sections >= 2 ? 7U : 4U,
                        std::to_string(info.high_entropy_sections) +
                        " PE section(s) have high sampled entropy (>= 7.20/8.00); this can indicate packing or compression.");
    }
    if (packer_named_section && info.high_entropy_sections != 0) {
        add_observation(info, 5, "Packer-like section naming is combined with high section entropy.");
    }

    const std::size_t directory_count_offset = optional + (is_64_bit ? 108U : 92U);
    const std::size_t directory_table_offset = optional + (is_64_bit ? 112U : 96U);
    std::uint32_t directory_count = 0;
    if (read_u32(data, directory_count_offset, directory_count) && directory_count > 1 &&
        optional_size >= (is_64_bit ? 128U : 112U)) {
        std::uint32_t import_rva = 0;
        std::uint32_t import_size = 0;
        if (read_u32(data, directory_table_offset + 8U, import_rva) &&
            read_u32(data, directory_table_offset + 12U, import_size) && import_rva != 0) {
            const ImportSignals imports = inspect_imports(input, file_size, import_rva, import_size,
                                                           size_of_headers, sections, is_64_bit);
            info.suspicious_import_count = imports.suspicious_count;
            if (!imports.parsed) {
                add_observation(info, 15, "PE import directory is truncated or cannot be mapped safely within the file.");
            }
            if (imports.suspicious_count >= 2) {
                const bool has_memory_write = imports.names.contains("WriteProcessMemory") ||
                                              imports.names.contains("NtWriteVirtualMemory");
                const bool has_remote_execution = imports.names.contains("CreateRemoteThread") ||
                                                  imports.names.contains("NtCreateThreadEx") ||
                                                  imports.names.contains("QueueUserAPC") ||
                                                  imports.names.contains("SetThreadContext");
                if (has_memory_write && has_remote_execution) {
                    add_observation(info, 14, "Imports include a process-memory write API and a remote-execution API; manual review is recommended.");
                } else {
                    add_observation(info, 6, "Multiple imports associated with process or payload manipulation were found; manual review is recommended.");
                }
            }
            const bool has_download = imports.names.contains("URLDownloadToFileA") ||
                                      imports.names.contains("URLDownloadToFileW") ||
                                      imports.names.contains("WinHttpReadData") ||
                                      imports.names.contains("InternetReadFile");
            const bool has_execution = imports.names.contains("WinExec") ||
                                       imports.names.contains("CreateProcessA") ||
                                       imports.names.contains("CreateProcessW") ||
                                       imports.names.contains("ShellExecuteA") ||
                                       imports.names.contains("ShellExecuteW");
            if (has_download && has_execution) {
                add_observation(info, 8, "Imports combine network-content retrieval with process or shell execution APIs.");
            }
        }
    }

    if (maximum_raw_end < file_size) {
        info.overlay_bytes = file_size - maximum_raw_end;
        if (info.overlay_bytes >= 4096) {
            add_observation(info, 5, "File contains an overlay after the mapped PE sections; this is informational, not proof of malware.");
        }
    }

    return info;
}

} // namespace aegis
