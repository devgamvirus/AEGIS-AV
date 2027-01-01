#include "aegis/exclusions.hpp"
#include "aegis/hash.hpp"
#include "aegis/hash_db.hpp"
#include "aegis/pe_analyzer.hpp"
#include "aegis/report.hpp"
#include "aegis/scanner.hpp"
#include "aegis/schedule.hpp"

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

namespace {

int failures = 0;
int checks = 0;

void check(bool condition, const std::string& name) {
    ++checks;
    if (condition) {
        std::cout << "[PASS] " << name << "\n";
    } else {
        std::cerr << "[FAIL] " << name << "\n";
        ++failures;
    }
}

void put_u16(std::vector<unsigned char>& data, std::size_t offset, std::uint16_t value) {
    data[offset] = static_cast<unsigned char>(value & 0xFFU);
    data[offset + 1] = static_cast<unsigned char>((value >> 8) & 0xFFU);
}

void put_u32(std::vector<unsigned char>& data, std::size_t offset, std::uint32_t value) {
    for (unsigned int index = 0; index < 4; ++index) {
        data[offset + index] = static_cast<unsigned char>((value >> (index * 8)) & 0xFFU);
    }
}

void put_u64(std::vector<unsigned char>& data, std::size_t offset, std::uint64_t value) {
    for (unsigned int index = 0; index < 8; ++index) {
        data[offset + index] = static_cast<unsigned char>((value >> (index * 8)) & 0xFFU);
    }
}

bool write_bytes(const fs::path& path, const void* data, std::size_t size) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) return false;
    if (size != 0) file.write(static_cast<const char*>(data), static_cast<std::streamsize>(size));
    file.flush();
    return static_cast<bool>(file);
}

bool write_bytes(const fs::path& path, const std::vector<unsigned char>& bytes) {
    return write_bytes(path, bytes.data(), bytes.size());
}

bool write_text(const fs::path& path, const std::string& text) {
    return write_bytes(path, text.data(), text.size());
}

std::string read_text(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) return {};
    return std::string(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
}

std::string wide_to_utf8(const std::wstring& value) {
    if (value.empty()) return {};
    const int needed = WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
                                           nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string output(static_cast<std::size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
                        output.data(), needed, nullptr, nullptr);
    return output;
}

constexpr std::size_t kPeOffset = 0x80;
constexpr std::size_t kOptionalOffset = kPeOffset + 4 + 20;
constexpr std::size_t kRawOffset = 0x200;
constexpr std::size_t kRawSize = 0x2000;

// Builds a syntactically valid PE image. The import directory (when requested)
// lives at RVA 0x1100 inside the single .text section (VA 0x1000, raw 0x200).
std::vector<unsigned char> make_test_pe(bool include_injection_imports, bool high_entropy,
                                        bool is_64_bit = true) {
    const std::size_t optional_size = is_64_bit ? 240U : 224U;
    const std::size_t section_offset = kOptionalOffset + optional_size;
    std::vector<unsigned char> bytes(kRawOffset + kRawSize, 0);

    bytes[0] = 'M';
    bytes[1] = 'Z';
    put_u32(bytes, 0x3C, static_cast<std::uint32_t>(kPeOffset));
    bytes[kPeOffset] = 'P';
    bytes[kPeOffset + 1] = 'E';

    const std::size_t coff = kPeOffset + 4;
    put_u16(bytes, coff, is_64_bit ? 0x8664 : 0x014C);
    put_u16(bytes, coff + 2, 1);
    put_u16(bytes, coff + 16, static_cast<std::uint16_t>(optional_size));

    put_u16(bytes, kOptionalOffset, is_64_bit ? 0x20B : 0x10B);
    put_u32(bytes, kOptionalOffset + 16, 0x1000); // AddressOfEntryPoint
    put_u32(bytes, kOptionalOffset + 32, 0x1000); // SectionAlignment
    put_u32(bytes, kOptionalOffset + 36, 0x200);  // FileAlignment
    put_u32(bytes, kOptionalOffset + 56, 0x3000); // SizeOfImage
    put_u32(bytes, kOptionalOffset + 60, 0x200);  // SizeOfHeaders
    put_u32(bytes, kOptionalOffset + (is_64_bit ? 108U : 92U), 16); // NumberOfRvaAndSizes

    if (high_entropy) {
        std::uint32_t state = 0xA341316CU;
        for (std::size_t index = kRawOffset; index < bytes.size(); ++index) {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            bytes[index] = static_cast<unsigned char>(state & 0xFFU);
        }
    }

    const std::string section_name = ".text";
    std::copy(section_name.begin(), section_name.end(), bytes.begin() + static_cast<std::ptrdiff_t>(section_offset));
    put_u32(bytes, section_offset + 8, static_cast<std::uint32_t>(kRawSize)); // VirtualSize
    put_u32(bytes, section_offset + 12, 0x1000);                              // VirtualAddress
    put_u32(bytes, section_offset + 16, static_cast<std::uint32_t>(kRawSize)); // SizeOfRawData
    put_u32(bytes, section_offset + 20, static_cast<std::uint32_t>(kRawOffset)); // PointerToRawData
    put_u32(bytes, section_offset + 36, 0x60000020);                          // RX code

    if (include_injection_imports) {
        const std::size_t data_directory = kOptionalOffset + (is_64_bit ? 112U : 96U);
        put_u32(bytes, data_directory + 8, 0x1100); // Import Directory RVA
        put_u32(bytes, data_directory + 12, 40);    // Import Directory size

        // IMAGE_IMPORT_DESCRIPTOR at RVA 0x1100 -> file offset 0x300.
        put_u32(bytes, 0x300, 0x1140); // OriginalFirstThunk
        put_u32(bytes, 0x30C, 0x1180); // Name
        put_u32(bytes, 0x310, 0x1160); // FirstThunk
        // The zero-filled second descriptor is the required terminator.

        if (is_64_bit) {
            put_u64(bytes, 0x340, 0x11A0);
            put_u64(bytes, 0x348, 0x11C0);
            put_u64(bytes, 0x350, 0);
        } else {
            put_u32(bytes, 0x340, 0x11A0);
            put_u32(bytes, 0x344, 0x11C0);
            put_u32(bytes, 0x348, 0);
        }
        const std::string module_name = "KERNEL32.dll";
        std::copy(module_name.begin(), module_name.end(), bytes.begin() + 0x380);
        put_u16(bytes, 0x3A0, 0);
        const std::string memory_write = "WriteProcessMemory";
        std::copy(memory_write.begin(), memory_write.end(), bytes.begin() + 0x3A2);
        put_u16(bytes, 0x3C0, 0);
        const std::string remote_thread = "CreateRemoteThread";
        std::copy(remote_thread.begin(), remote_thread.end(), bytes.begin() + 0x3C2);
    }
    return bytes;
}

const std::size_t kSectionOffset32Plus = kOptionalOffset + 240;
const std::size_t kSectionOffset32 = kOptionalOffset + 224;

struct TempRoot {
    fs::path path;
    TempRoot() {
        path = fs::temp_directory_path() /
            (L"AegisCoreTest-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
             std::to_wstring(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::error_code ec;
        fs::create_directories(path, ec);
        if (ec) throw std::runtime_error("cannot create temp directory");
    }
    ~TempRoot() {
        std::error_code ec;
        for (int attempt = 0; attempt < 5; ++attempt) {
            fs::remove_all(path, ec);
            if (!ec) break;
            ec.clear();
            std::this_thread::sleep_for(std::chrono::milliseconds(80));
        }
    }
};

void section(const char* name, const std::function<void(const fs::path&)>& body) {
    const int before = failures;
    try {
        TempRoot root;
        body(root.path);
    } catch (const std::exception& exception) {
        ++failures;
        std::cerr << "  [FAIL] exception: " << exception.what() << "\n";
    }
    if (failures == before) std::cout << "[OK] " << name << "\n";
    else std::cerr << "[SECTION FAILED] " << name << "\n";
}

// ---------------------------------------------------------------------------

void test_sha256(const fs::path& root) {
    const auto abc_file = root / L"abc.bin";
    check(write_text(abc_file, "abc"), "abc.bin written");
    const auto hash = aegis::calculate_sha256(abc_file, 1024);
    check(hash.ok, "SHA-256 calculation succeeds");
    check(hash.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "SHA-256 matches the published abc test vector");
    check(!aegis::calculate_sha256(abc_file, 2).ok, "SHA-256 size limit is enforced");

    const auto empty_file = root / L"empty.bin";
    check(write_bytes(empty_file, nullptr, 0) || write_text(empty_file, ""), "empty file written");
    const auto empty_hash = aegis::calculate_sha256(empty_file, 1024);
    check(empty_hash.ok &&
          empty_hash.sha256 == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "SHA-256 matches the published empty-input vector");

    const auto missing = aegis::calculate_sha256(root / L"missing.bin", 1024);
    check(!missing.ok && !missing.error.empty(), "SHA-256 fails cleanly for a missing file");

    // Cancellation is cooperative and reported as a failure, never as a hash.
    std::atomic_bool cancel{true};
    const auto cancelled = aegis::calculate_sha256(abc_file, 1024, &cancel);
    check(!cancelled.ok && cancelled.sha256.empty(), "SHA-256 reports cancellation without returning a digest");

    // One MiB + a few bytes exercises multiple read buffers.
    const std::string large(1024 * 1024 + 17, 'Z');
    const auto large_file = root / L"large.bin";
    check(write_text(large_file, large), "large file written");
    const auto large_hash = aegis::calculate_sha256(large_file, 4 * 1024 * 1024);
    check(large_hash.ok && large_hash.sha256.size() == 64, "SHA-256 handles multi-buffer files");
}

void test_hash_database(const fs::path& root) {
    const std::string abc_hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    std::string second_hash(63, '0');
    second_hash.push_back('1');
    std::string upper_abc = abc_hash;
    for (char& ch : upper_abc) {
        if (ch >= 'a' && ch <= 'f') ch = static_cast<char>(ch - 'a' + 'A');
    }
    const auto db_file = root / L"hashes.txt";
    check(write_text(db_file,
        "# test database\n"
        "\n" +
        upper_abc + "\tABC test sample\n" +
        second_hash + "   Second Sample\n"),
        "hash database written");
    aegis::HashDatabase database;
    std::wstring error;
    check(database.load(db_file, error), "hash database loads");
    check(database.size() == 2, "hash database entry count is correct");
    const auto label = database.lookup(abc_hash);
    check(label.has_value() && *label == "ABC test sample", "lookup is case-insensitive and returns the label");
    const auto second = database.lookup(std::string(63, '0') + "1");
    check(second.has_value() && *second == "Second Sample", "space-separated entries are parsed");
    check(!database.lookup(std::string(64, 'f')).has_value(), "unknown hash has no label");

    const auto invalid_db = root / L"invalid-hashes.txt";
    check(write_text(invalid_db, "not-a-sha256\tBad entry\n"), "invalid database written");
    aegis::HashDatabase rejected;
    error.clear();
    check(!rejected.load(invalid_db, error), "database with an invalid hash is rejected");
    check(!error.empty(), "invalid database reports an error");
    check(rejected.size() == 0, "rejected database leaves no partial entries");

    const auto short_db = root / L"short-hashes.txt";
    check(write_text(short_db, "abcdef\tToo short\n"), "short-hash database written");
    error.clear();
    check(!rejected.load(short_db, error) && rejected.size() == 0, "short hashes are rejected");

    aegis::HashDatabase missing;
    error.clear();
    check(!missing.load(root / L"no-such-db.txt", error) && !error.empty(),
          "missing database fails with an error");
}

void test_hash_validation() {
    check(aegis::is_valid_sha256(std::string(64, 'a')), "64 lowercase hex digits are valid");
    check(aegis::is_valid_sha256(std::string(64, 'F')), "64 uppercase hex digits are valid");
    check(!aegis::is_valid_sha256(""), "empty string is not a valid hash");
    check(!aegis::is_valid_sha256("not-a-hash"), "arbitrary text is not a valid hash");
    check(!aegis::is_valid_sha256(std::string(63, 'a')), "63 hex digits are rejected");
    check(!aegis::is_valid_sha256(std::string(65, 'a')), "65 hex digits are rejected");
    std::string non_hex(64, 'a');
    non_hex[31] = 'g';
    check(!aegis::is_valid_sha256(non_hex), "non-hex characters are rejected");
}

void test_confirmed_detection_and_verdicts(const fs::path& root) {
    const auto sample = root / L"abc.bin";
    check(write_text(sample, "abc"), "abc.bin written");
    const auto db_file = root / L"hashes.txt";
    check(write_text(db_file,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\tABC test sample\n"),
        "hash database written");
    aegis::HashDatabase database;
    std::wstring error;
    check(aegis::load_hash_database(db_file, database, error), "hash database loaded through scanner API");

    aegis::ScanOptions options;
    options.target = sample;
    const auto scan = aegis::scan_target(options, database);
    check(scan.scanned == 1 && scan.detections == 1, "scanner pipeline reports a configured hash hit");
    check(scan.suspicious == 0 && scan.errors == 0 && scan.quarantined == 0, "hash hit is classified only as a detection");
    check(!scan.results.empty() && scan.results.front().verdict == "malicious",
          "scanner pipeline assigns the exact-hash verdict");
    check(!scan.results.empty() && scan.results.front().hash_database_label == "ABC test sample",
          "scanner records the matched label");

    // Without the database entry the same file is clean.
    aegis::HashDatabase empty_database;
    const auto clean_scan = aegis::scan_target(options, empty_database);
    check(!clean_scan.results.empty() && clean_scan.results.front().verdict == "no_detection" &&
          clean_scan.detections == 0, "file without a database match is not reported as a detection");

    // Missing target: controlled error, no detection.
    aegis::ScanOptions missing_options;
    missing_options.target = root / L"does-not-exist.bin";
    const auto missing_scan = aegis::scan_target(missing_options, empty_database);
    check(missing_scan.errors == 1 && missing_scan.detections == 0 && !missing_scan.results.empty() &&
          missing_scan.results.front().verdict == "scan_error" && missing_scan.results.front().transient_error,
          "missing target yields a transient-controlled scan_error");

    // Oversized file is skipped, never hashed or classified.
    const auto oversized = root / L"oversized.bin";
    check(write_text(oversized, "this is longer than two bytes"), "oversized file written");
    aegis::ScanOptions skip_options;
    skip_options.target = oversized;
    skip_options.max_file_size_bytes = 2;
    const auto skipped_scan = aegis::scan_target(skip_options, empty_database);
    check(skipped_scan.skipped == 1 && skipped_scan.scanned == 0 && skipped_scan.detections == 0 &&
          !skipped_scan.results.empty() && skipped_scan.results.front().verdict == "skipped" &&
          skipped_scan.results.front().verdict != "no_detection",
          "oversized file is reported as skipped, not clean");

    // Heuristic suspicion alone never becomes a detection and never quarantines.
    auto suspicious_bytes = make_test_pe(false, false);
    put_u32(suspicious_bytes, kSectionOffset32Plus + 36, 0xE0000020); // writable + executable
    put_u32(suspicious_bytes, kOptionalOffset + 16, 0x9000);          // entry point outside .text
    const auto suspicious_file = root / L"suspicious.exe";
    check(write_bytes(suspicious_file, suspicious_bytes), "suspicious PE written");
    const auto suspicious_info = aegis::analyze_pe(suspicious_file);
    check(suspicious_info.is_pe && suspicious_info.heuristic_score >= 40,
          "test PE crosses the heuristic review threshold (" + std::to_string(suspicious_info.heuristic_score) + ")");
    aegis::ScanOptions quarantine_options;
    quarantine_options.target = suspicious_file;
    quarantine_options.quarantine_matches = true;
    quarantine_options.quarantine_directory = root / L"quarantine";
    const auto suspicious_scan = aegis::scan_target(quarantine_options, empty_database);
    check(!suspicious_scan.results.empty() && suspicious_scan.results.front().verdict == "suspicious",
          "high heuristic score yields the suspicious verdict");
    check(suspicious_scan.detections == 0 && suspicious_scan.suspicious == 1 && suspicious_scan.quarantined == 0,
          "heuristic suspicion is counted separately from confirmed detections");
    check(fs::exists(suspicious_file) && !suspicious_scan.results.front().quarantined,
          "heuristic suspicion never triggers quarantine");
    check(!fs::exists(root / L"quarantine") || fs::is_empty(root / L"quarantine"),
          "quarantine directory stays empty for heuristic-only files");

    // YARA failure must not leave a file classified as clean.
    aegis::ScanOptions yara_options;
    yara_options.target = sample;
    yara_options.yara_executable = root / L"missing-yara.exe";
    yara_options.yara_rules = root / L"rules.yar";
    check(write_text(yara_options.yara_rules, "rule dummy { condition: false }\n"), "rules file written");
    const auto yara_scan = aegis::scan_target(yara_options, empty_database);
    check(!yara_scan.results.empty() && yara_scan.results.front().verdict == "analysis_incomplete",
          "YARA failure yields analysis_incomplete instead of clean");
    check(yara_scan.errors == 1 && yara_scan.detections == 0 && yara_scan.scanned == 0,
          "analysis_incomplete is counted as an error, not as a scan or detection");
}

void test_pe_valid_and_formats(const fs::path& root) {
    const auto pe64_file = root / L"valid-pe64.exe";
    check(write_bytes(pe64_file, make_test_pe(false, false, true)), "PE32+ written");
    const auto pe64 = aegis::analyze_pe(pe64_file);
    check(pe64.is_pe && pe64.is_64_bit, "Well-formed PE32+ headers are accepted");
    check(pe64.section_count == 1, "PE section metadata is extracted");
    check(pe64.high_entropy_sections == 0 && pe64.suspicious_import_count == 0,
          "plain PE32+ produces no entropy or import findings");

    const auto pe32_file = root / L"valid-pe32.exe";
    check(write_bytes(pe32_file, make_test_pe(false, false, false)), "PE32 written");
    const auto pe32 = aegis::analyze_pe(pe32_file);
    check(pe32.is_pe && !pe32.is_64_bit, "Well-formed PE32 headers are accepted");
    check(pe32.section_count == 1, "PE32 section count is extracted");

    const auto pe32_imports_file = root / L"pe32-imports.exe";
    check(write_bytes(pe32_imports_file, make_test_pe(true, false, false)), "PE32 with imports written");
    const auto pe32_imports = aegis::analyze_pe(pe32_imports_file);
    check(pe32_imports.is_pe && pe32_imports.suspicious_import_count >= 2,
          "PE32 32-bit thunks are parsed for process-manipulation imports");
    check(pe32_imports.heuristic_score >= 14, "PE32 import combination raises the review score");

    const auto injection_file = root / L"injection-imports.exe";
    check(write_bytes(injection_file, make_test_pe(true, false, true)), "PE32+ with imports written");
    const auto injection = aegis::analyze_pe(injection_file);
    check(injection.is_pe, "PE with an import directory is accepted");
    check(injection.suspicious_import_count >= 2, "Process-manipulation imports are enumerated");
    check(injection.heuristic_score >= 14, "Correlated process-memory and remote-execution imports raise review score");
}

void test_pe_truncated_and_malformed(const fs::path& root) {
    const auto full = make_test_pe(false, false, true);

    const auto tiny = root / L"tiny.bin";
    check(write_bytes(tiny, full.data(), 10), "10-byte file written");
    const auto tiny_info = aegis::analyze_pe(tiny);
    check(!tiny_info.is_pe, "Files shorter than the minimum PE header are rejected");

    const auto no_pe = root / L"mz-only.bin";
    check(write_bytes(no_pe, full.data(), 64), "file truncated right after the DOS header written");
    const auto no_pe_info = aegis::analyze_pe(no_pe);
    check(!no_pe_info.is_pe && !no_pe_info.observations.empty(), "Truncated DOS header yields a diagnostic");

    const auto bad_offset = root / L"bad-e_lfanew.exe";
    {
        std::vector<unsigned char> bytes = full;
        put_u32(bytes, 0x3C, 0xFFFFFFF0U);
        check(write_bytes(bad_offset, bytes), "bad e_lfanew written");
    }
    const auto bad_offset_info = aegis::analyze_pe(bad_offset);
    check(!bad_offset_info.is_pe && !bad_offset_info.observations.empty(),
          "Out-of-range PE header offset is rejected");

    const auto no_signature = root / L"no-pe-signature.exe";
    {
        std::vector<unsigned char> bytes = full;
        bytes[kPeOffset] = 'X';
        check(write_bytes(no_signature, bytes), "missing PE signature written");
    }
    const auto no_signature_info = aegis::analyze_pe(no_signature);
    check(!no_signature_info.is_pe && !no_signature_info.observations.empty(), "Missing PE signature is diagnosed");

    const auto truncated_optional = root / L"truncated-optional.exe";
    check(write_bytes(truncated_optional, full.data(), kOptionalOffset + 40), "optional header truncated");
    const auto truncated_optional_info = aegis::analyze_pe(truncated_optional);
    check(!truncated_optional_info.is_pe && !truncated_optional_info.observations.empty(),
          "PE truncated inside the optional header is rejected");

    const auto truncated_sections = root / L"truncated-sections.exe";
    check(write_bytes(truncated_sections, full.data(), kSectionOffset32Plus + 10), "section table truncated");
    const auto truncated_sections_info = aegis::analyze_pe(truncated_sections);
    check(!truncated_sections_info.is_pe && !truncated_sections_info.observations.empty(),
          "PE truncated inside the section table is rejected");

    const auto zero_sections = root / L"zero-sections.exe";
    {
        std::vector<unsigned char> bytes = full;
        put_u16(bytes, kPeOffset + 4 + 2, 0);
        check(write_bytes(zero_sections, bytes), "zero-section PE written");
    }
    const auto zero_sections_info = aegis::analyze_pe(zero_sections);
    check(!zero_sections_info.is_pe && !zero_sections_info.observations.empty(), "Zero section count is rejected");

    const auto bad_magic = root / L"bad-magic.exe";
    {
        std::vector<unsigned char> bytes = full;
        put_u16(bytes, kOptionalOffset, 0x999);
        check(write_bytes(bad_magic, bytes), "bad optional magic written");
    }
    const auto bad_magic_info = aegis::analyze_pe(bad_magic);
    check(!bad_magic_info.is_pe && !bad_magic_info.observations.empty(), "Unknown optional-header magic is rejected");

    const auto short_optional = root / L"short-optional.exe";
    {
        std::vector<unsigned char> bytes = full;
        put_u16(bytes, kPeOffset + 4 + 16, 80);
        check(write_bytes(short_optional, bytes), "undersized optional header written");
    }
    const auto short_optional_info = aegis::analyze_pe(short_optional);
    check(!short_optional_info.is_pe && !short_optional_info.observations.empty(),
          "Optional header shorter than the format minimum is rejected");

    const auto malformed_pe = root / L"bad-pe.bin";
    {
        unsigned char bytes[64]{};
        bytes[0] = 'M';
        bytes[1] = 'Z';
        bytes[0x3C] = 0xF0;
        bytes[0x3D] = 0xFF;
        bytes[0x3E] = 0xFF;
        bytes[0x3F] = 0x7F;
        check(write_bytes(malformed_pe, bytes, sizeof(bytes)), "malformed PE written");
    }
    const auto pe = aegis::analyze_pe(malformed_pe);
    check(!pe.is_pe, "Malformed PE header is not accepted");
    check(!pe.observations.empty(), "Malformed PE produces a diagnostic observation");
}

void test_pe_offsets_and_overflow(const fs::path& root) {
    // Invalid section raw range (pointer beyond EOF).
    const auto bad_raw = root / L"bad-raw-range.exe";
    {
        auto bytes = make_test_pe(false, false);
        put_u32(bytes, kSectionOffset32Plus + 20, 0x7FFFFFFFU);
        check(write_bytes(bad_raw, bytes), "PE with out-of-range raw pointer written");
    }
    const auto bad_raw_info = aegis::analyze_pe(bad_raw);
    check(bad_raw_info.is_pe && !bad_raw_info.observations.empty(), "Out-of-range section raw offset is diagnosed");
    check(bad_raw_info.heuristic_score >= 35, "Out-of-range section raw offset raises the review score");

    // 32-bit style overflow attempt: raw pointer + raw size wraps around 2^32.
    const auto overflow_raw = root / L"overflow-raw-range.exe";
    {
        auto bytes = make_test_pe(false, false);
        put_u32(bytes, kSectionOffset32Plus + 16, 0xFFFFFFF0U); // SizeOfRawData
        put_u32(bytes, kSectionOffset32Plus + 20, 0xFFFFF000U); // PointerToRawData
        check(write_bytes(overflow_raw, bytes), "PE with overflowing raw range written");
    }
    const auto overflow_raw_info = aegis::analyze_pe(overflow_raw);
    check(overflow_raw_info.is_pe && overflow_raw_info.heuristic_score >= 35,
          "Raw offset/size 32-bit overflow is detected as an invalid range");

    // Overflow attempts in virtual address/entry point and import directory fields.
    const auto overflow_virtual = root / L"overflow-virtual.exe";
    {
        auto bytes = make_test_pe(true, false);
        put_u32(bytes, kSectionOffset32Plus + 8, 0xFFFFFFFFU);  // VirtualSize
        put_u32(bytes, kSectionOffset32Plus + 12, 0xFFFFF000U); // VirtualAddress
        put_u32(bytes, kOptionalOffset + 16, 0xFFFFFFF0U);      // entry point
        put_u32(bytes, kOptionalOffset + 56, 0xFFFFFFFFU);      // SizeOfImage
        put_u32(bytes, kOptionalOffset + 60, 0xFFFFFFFFU);      // SizeOfHeaders
        const std::size_t import_directory = kOptionalOffset + 112 + 8;
        put_u32(bytes, import_directory, 0xFFFFFFF0U);          // Import RVA
        put_u32(bytes, import_directory + 4, 0xFFFFFFFFU);      // Import size
        check(write_bytes(overflow_virtual, bytes), "PE with overflowing RVA fields written");
    }
    const auto overflow_virtual_info = aegis::analyze_pe(overflow_virtual);
    check(overflow_virtual_info.is_pe && overflow_virtual_info.suspicious_import_count == 0,
          "Overflowing import RVA is bounded and ignored safely");
    check(!overflow_virtual_info.observations.empty(), "Overflowing PE fields produce diagnostics without crashing");

    // Malformed import directory: descriptor chain never terminates within the file.
    const auto malformed_import_file = root / L"malformed-import-directory.exe";
    {
        auto bytes = make_test_pe(false, false);
        put_u32(bytes, kOptionalOffset + 112 + 8, 0xFFFFFFF0U);
        put_u32(bytes, kOptionalOffset + 112 + 12, 40);
        check(write_bytes(malformed_import_file, bytes), "PE with malformed import directory written");
    }
    const auto malformed_import_pe = aegis::analyze_pe(malformed_import_file);
    check(malformed_import_pe.is_pe && malformed_import_pe.suspicious_import_count == 0,
          "Out-of-range import directory is bounded and ignored safely");

    // Import directory mapped to valid memory but without a terminator descriptor.
    const auto unterminated_imports = root / L"unterminated-imports.exe";
    {
        auto bytes = make_test_pe(true, false);
        // Point the import directory at the last 20 bytes of the .text raw data
        // (file offset 0x200 corresponds to RVA 0x1000) and fill them with non-zero data.
        const std::size_t tail = bytes.size() - 20;
        put_u32(bytes, kOptionalOffset + 112 + 8, static_cast<std::uint32_t>(0x1000U + (tail - kRawOffset)));
        put_u32(bytes, kOptionalOffset + 112 + 12, 20);
        for (std::size_t index = 0; index < 20; ++index) bytes[tail + index] = 0x41;
        check(write_bytes(unterminated_imports, bytes), "PE with unterminated import descriptor written");
    }
    const auto unterminated_info = aegis::analyze_pe(unterminated_imports);
    check(unterminated_info.is_pe && unterminated_info.heuristic_score >= 15,
          "Unterminated import directory is recorded as an incomplete import parse");

    // No file / empty file never crash.
    const auto missing_info = aegis::analyze_pe(root / L"no-such-pe.exe");
    check(!missing_info.is_pe && missing_info.observations.empty(), "Missing PE path returns an empty result");
}

void test_pe_entropy(const fs::path& root) {
    const auto zero_pe = root / L"low-entropy.exe";
    check(write_bytes(zero_pe, make_test_pe(false, false, true)), "low-entropy PE written");
    const auto zero_info = aegis::analyze_pe(zero_pe);
    check(zero_info.is_pe && zero_info.high_entropy_sections == 0 && zero_info.max_section_entropy == 0.0,
          "Zero-filled section is not reported as high entropy");

    const auto packed_pe_file = root / L"high-entropy-section.exe";
    check(write_bytes(packed_pe_file, make_test_pe(false, true, true)), "high-entropy PE written");
    const auto packed_pe = aegis::analyze_pe(packed_pe_file);
    check(packed_pe.high_entropy_sections == 1, "High-entropy PE section is identified");
    check(packed_pe.max_section_entropy > 7.2, "Maximum sampled section entropy is reported");

    // Entropy alone is weak: packer name + entropy stays far below the review threshold.
    const auto named_packed = root / L"upx0-entropy.exe";
    {
        auto bytes = make_test_pe(false, true, true);
        const char name[8] = {'U', 'P', 'X', '0', 0, 0, 0, 0};
        std::copy(name, name + 8, bytes.begin() + static_cast<std::ptrdiff_t>(kSectionOffset32Plus));
        check(write_bytes(named_packed, bytes), "packer-named PE written");
    }
    const auto named_info = aegis::analyze_pe(named_packed);
    check(named_info.high_entropy_sections == 1 && named_info.heuristic_score < 40,
          "Packer naming plus entropy remains a weak signal below the review threshold");
}

void test_unicode_paths(const fs::path& root) {
    const auto unicode_dir = root / L"pasta ção 日本語";
    std::error_code ec;
    fs::create_directories(unicode_dir, ec);
    check(!ec, "Unicode directory created");
    const auto unicode_file = unicode_dir / L"arquivo-áé-文件.txt";
    check(write_text(unicode_file, "abc"), "Unicode file written");
    const auto hash = aegis::calculate_sha256(unicode_file, 1024);
    check(hash.ok && hash.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "SHA-256 works with Unicode paths");

    aegis::HashDatabase database;
    std::wstring error;
    check(database.load(root / L"unicode-hashes.txt", error) == false && !error.empty(),
          "missing Unicode database reports an error");
    const auto db_file = unicode_dir / L"banco-ção.txt";
    check(write_text(db_file, hash.sha256 + "\tUnicode sample\n"), "Unicode hash database written");
    check(database.load(db_file, error), "Unicode path hash database loads");
    check(database.lookup(hash.sha256).has_value(), "Unicode path hash database lookup works");

    aegis::ScanOptions options;
    options.target = unicode_dir;
    const auto scan = aegis::scan_target(options, database);
    check(scan.scanned == 2 && scan.detections == 1,
          "Directory scan with Unicode path sees both the file and the database, one of them as a hit");
    bool found_unicode = false;
    for (const auto& result : scan.results) {
        if (result.path.filename() == L"arquivo-áé-文件.txt" && result.verdict == "malicious") {
            found_unicode = true;
        }
    }
    check(found_unicode, "Unicode file path is preserved in the scan results");

    const auto unicode_pe = unicode_dir / L"executável-ção.exe";
    check(write_bytes(unicode_pe, make_test_pe(false, false)), "Unicode-named PE written");
    const auto pe_info = aegis::analyze_pe(unicode_pe);
    check(pe_info.is_pe, "PE analysis works with Unicode paths");
}

void test_directory_scan_rules(const fs::path& root) {
    const auto tree = root / L"tree";
    const auto quarantine = tree / L"quarantine";
    std::error_code ec;
    fs::create_directories(quarantine / L"nested", ec);
    check(!ec, "scan tree created");
    check(write_text(tree / L"ok.txt", "ok"), "regular file written");
    check(write_text(quarantine / L"hidden.qtn", "quarantined bytes"), "quarantine file written");
    check(write_text(quarantine / L"nested" / L"deep.qtn", "deep quarantined bytes"), "nested quarantine file written");

    aegis::HashDatabase database;
    aegis::ScanOptions options;
    options.target = tree;
    options.quarantine_directory = quarantine;
    options.max_file_size_bytes = 16;
    const auto scan = aegis::scan_target(options, database);
    check(scan.scanned == 1 && scan.results.size() == 1, "Directory scan skips the quarantine subtree");
    bool saw_quarantine_file = false;
    for (const auto& result : scan.results) {
        if (result.path.wstring().find(L"quarantine") != std::wstring::npos) saw_quarantine_file = true;
    }
    check(!saw_quarantine_file, "No quarantine path appears in directory scan results");

    // Callback exceptions never abort the scan.
    const auto throwing_scan = aegis::scan_target(options, database, [](const aegis::ScanResult&) {
        throw std::runtime_error("callback failure");
    });
    check(throwing_scan.results.size() == 1, "Throwing callback does not abort or corrupt the scan");
}

void test_exclusions(const fs::path& root) {
    const auto tree = root / L"excl-tree";
    const auto skipped_dir = tree / L"pasta ignorada";
    const auto skipped_file = tree / L"skip-me.bin";
    const auto kept_file = tree / L"keep-me.bin";
    std::error_code ec;
    fs::create_directories(skipped_dir, ec);
    check(!ec, "exclusion tree created");
    check(write_text(skipped_dir / L"inside.txt", "abc"), "excluded directory child written");
    check(write_text(skipped_file, "abc"), "excluded file written");
    check(write_text(kept_file, "clean content"), "regular file written");

    const auto db_file = root / L"excl-db.txt";
    check(write_text(db_file,
                     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\tExclusionTest\n"),
          "exclusion test database written");
    aegis::HashDatabase database;
    std::wstring error;
    check(database.load(db_file, error), "exclusion test database loaded");

    const auto exclusions_file = root / L"exclusions.txt";
    std::string rules_text = "\xEF\xBB\xBF";
    rules_text += "# comment line\r\n\r\n  " + wide_to_utf8(skipped_dir.wstring()) + "  \r\n";
    rules_text += wide_to_utf8(skipped_file.wstring()) + "\r\n";
    check(write_text(exclusions_file, rules_text), "exclusions file written");
    std::vector<fs::path> rules;
    check(aegis::load_exclusions(exclusions_file, rules, error),
          "exclusions file loads with BOM, comments and blank lines");
    check(rules.size() == 2, "exactly two exclusion rules loaded");
    check(aegis::is_path_excluded(skipped_dir, rules), "excluded directory matches");
    check(aegis::is_path_excluded(skipped_dir / L"inside.txt", rules), "child of excluded directory matches");
    check(aegis::is_path_excluded(skipped_file, rules), "excluded file matches");
    check(!aegis::is_path_excluded(kept_file, rules), "unrelated file is not excluded");
    check(!aegis::is_path_excluded(tree / L"pasta ignorada2", rules),
          "directory that only shares a name prefix is not excluded");
    check(!aegis::is_path_excluded(tree / L"skip-me.bin.bak", rules),
          "file that only shares a name prefix is not excluded");
    std::wstring upper = skipped_file.wstring();
    for (wchar_t& ch : upper) {
        if (ch >= L'a' && ch <= L'z') ch = static_cast<wchar_t>(ch - L'a' + L'A');
    }
    check(aegis::is_path_excluded(upper, rules), "exclusion matching is case-insensitive");

    // Malformed rule files are rejected and leave the caller's rules unchanged.
    const auto bad_file = root / L"bad-exclusions.txt";
    std::vector<fs::path> kept_rules{kept_file};
    check(write_text(bad_file, "C:\\pasta\\*.exe\n"), "wildcard exclusion file written");
    check(!aegis::load_exclusions(bad_file, kept_rules, error) && !error.empty(),
          "wildcard exclusions are rejected");
    check(kept_rules.size() == 1 && kept_rules.front() == kept_file,
          "failed load leaves previous rules unchanged");
    check(write_text(bad_file, "relative\\folder\n"), "relative exclusion file written");
    check(!aegis::load_exclusions(bad_file, kept_rules, error), "relative exclusions are rejected");
    check(write_text(bad_file, "C:\\\n"), "drive-root exclusion file written");
    check(!aegis::load_exclusions(bad_file, kept_rules, error), "drive-root exclusions are rejected");
    check(write_text(bad_file, "\xFF\xFE\n"), "invalid UTF-8 exclusion file written");
    check(!aegis::load_exclusions(bad_file, kept_rules, error), "invalid UTF-8 exclusions are rejected");
    check(!aegis::load_exclusions(root / L"missing-exclusions.txt", kept_rules, error),
          "missing exclusions file is rejected");

    aegis::ScanOptions options;
    options.target = tree;
    options.excluded_paths = rules;
    const auto scan = aegis::scan_target(options, database);
    check(scan.excluded == 1 && scan.scanned == 1 && scan.detections == 0 && scan.suspicious == 0,
          "scan reports the excluded file, skips the excluded directory and never matches its content");
    check(scan.results.size() == 2, "scan result contains only the kept file and the excluded file");
    bool excluded_ok = false;
    bool kept_ok = false;
    bool saw_dir_child = false;
    for (const auto& result : scan.results) {
        if (result.path == skipped_file && result.verdict == "excluded" && result.sha256.empty() &&
            result.skipped == false) {
            excluded_ok = true;
        }
        if (result.path == kept_file && result.verdict == "no_detection") kept_ok = true;
        if (result.path.filename() == L"inside.txt") saw_dir_child = true;
    }
    check(excluded_ok, "excluded file has verdict 'excluded' and was not hashed");
    check(kept_ok, "kept file was scanned normally");
    check(!saw_dir_child, "excluded directory subtree is never visited");

    aegis::ScanOptions excluded_file_target;
    excluded_file_target.target = skipped_file;
    excluded_file_target.excluded_paths = rules;
    const auto file_scan = aegis::scan_target(excluded_file_target, database);
    check(file_scan.excluded == 1 && file_scan.scanned == 0 && file_scan.detections == 0 &&
              file_scan.results.size() == 1 && file_scan.results.front().verdict == "excluded",
          "excluded file given directly as target is reported as excluded");

    aegis::ScanOptions excluded_dir_target;
    excluded_dir_target.target = skipped_dir;
    excluded_dir_target.excluded_paths = rules;
    const auto dir_scan = aegis::scan_target(excluded_dir_target, database);
    check(dir_scan.excluded == 1 && dir_scan.scanned == 0 && dir_scan.detections == 0 &&
              dir_scan.results.size() == 1 && dir_scan.results.front().verdict == "excluded",
          "excluded directory given directly as target suppresses its whole subtree");

    // Report marks excluded results.
    const auto report_path = root / L"excluded-report.jsonl";
    check(aegis::write_jsonl_report(report_path, scan, error), "excluded scan report is written");
    const std::string report = read_text(report_path);
    check(report.find("\"verdict\":\"excluded\"") != std::string::npos &&
              report.find("\"excluded\":true") != std::string::npos,
          "JSONL report marks excluded results");
    check(report.find("\"excluded\":false") != std::string::npos,
          "JSONL report marks non-excluded results as not excluded");
}

void test_schedule_builders(const fs::path& root) {
    check(aegis::is_valid_daily_time(L"00:00") && aegis::is_valid_daily_time(L"03:30") &&
              aegis::is_valid_daily_time(L"23:59"),
          "valid 24-hour times are accepted");
    check(!aegis::is_valid_daily_time(L"24:00") && !aegis::is_valid_daily_time(L"12:60") &&
              !aegis::is_valid_daily_time(L"3:00") && !aegis::is_valid_daily_time(L"03:0") &&
              !aegis::is_valid_daily_time(L"ab:cd") && !aegis::is_valid_daily_time(L""),
          "invalid times are rejected");

    check(aegis::is_valid_task_name(L"AEGIS AV Scheduled Scan") &&
              aegis::is_valid_task_name(L"Aegis_scan-1.0"),
          "valid task names are accepted");
    check(!aegis::is_valid_task_name(L"") && !aegis::is_valid_task_name(L"bad/name") &&
              !aegis::is_valid_task_name(L" leading") && !aegis::is_valid_task_name(std::wstring(121, L'a')),
          "invalid task names are rejected");

    check(aegis::quote_windows_argument(L"C:\\Program Files\\AEGIS AV\\aegis.exe") ==
              L"\"C:\\Program Files\\AEGIS AV\\aegis.exe\"",
          "argument quoting wraps paths with spaces");
    check(aegis::quote_windows_argument(L"") == L"\"\"", "empty argument is quoted");
    check(aegis::quote_windows_argument(L"a\"b") == L"\"a\\\"b\"", "embedded quotes are escaped");
    check(aegis::quote_windows_argument(L"C:\\dir with space\\") == L"\"C:\\dir with space\\\\\"",
          "trailing backslashes are escaped before the closing quote");
    check(aegis::xml_escape(L"a&b<c>\"d\"'e'") == L"a&amp;b&lt;c&gt;&quot;d&quot;&apos;e&apos;",
          "XML special characters are escaped");

    const auto folder = root / L"pasta de varredura";
    const auto report = root / L"reports" / L"scan report.jsonl";
    const auto database = root / L"db.txt";
    const auto quarantine = root / L"quarantine dir";
    aegis::ScheduledScanConfig config;
    config.executable = L"C:\\Program Files\\AEGIS AV\\aegis.exe";
    config.folder = folder;
    config.report = report;
    config.database = database;
    config.quarantine_directory = quarantine;
    config.quarantine = true;
    config.time_hhmm = L"03:30";

    std::wstring error;
    const std::wstring arguments = aegis::build_scan_action_arguments(config, error);
    const std::wstring expected_arguments =
        L"scan \"" + folder.wstring() + L"\" --report \"" + report.wstring() +
        L"\" --db \"" + database.wstring() + L"\" --quarantine --quarantine-dir \"" +
        quarantine.wstring() + L"\"";
    check(arguments == expected_arguments && error.empty(),
          "scheduled scan arguments quote every path and include quarantine/database options");

    aegis::ScheduledScanConfig no_quarantine = config;
    no_quarantine.quarantine = false;
    no_quarantine.database.clear();
    const std::wstring plain_arguments = aegis::build_scan_action_arguments(no_quarantine, error);
    check(plain_arguments.find(L"--quarantine") == std::wstring::npos &&
              plain_arguments.find(L"--db") == std::wstring::npos,
          "scheduled scan options are omitted when disabled");

    aegis::ScheduledScanConfig invalid_config = config;
    invalid_config.folder = L"relative\\folder";
    check(aegis::build_scan_action_arguments(invalid_config, error).empty() && !error.empty(),
          "relative scheduled folder is rejected");
    invalid_config = config;
    invalid_config.report = L"";
    check(aegis::build_scan_action_arguments(invalid_config, error).empty() && !error.empty(),
          "missing scheduled report path is rejected");
    invalid_config = config;
    invalid_config.time_hhmm = L"25:00";
    check(aegis::build_scan_action_arguments(invalid_config, error).empty() && !error.empty(),
          "invalid scheduled time is rejected");
    invalid_config = config;
    invalid_config.quarantine_directory = L"relative-vault";
    check(aegis::build_scan_action_arguments(invalid_config, error).empty() && !error.empty(),
          "relative quarantine directory is rejected when quarantine is enabled");

    std::wstring xml;
    check(aegis::build_scheduled_task_xml(config, L"2026-12-31", xml, error),
          "scheduled task XML builds: " + wide_to_utf8(error));
    check(xml.find(L"<StartBoundary>2026-12-31T03:30:00</StartBoundary>") != std::wstring::npos,
          "scheduled task XML has the daily start boundary");
    check(xml.find(L"<DaysInterval>1</DaysInterval>") != std::wstring::npos,
          "scheduled task XML repeats daily");
    check(xml.find(L"<LogonType>InteractiveToken</LogonType>") != std::wstring::npos &&
              xml.find(L"<RunLevel>LeastPrivilege</RunLevel>") != std::wstring::npos,
          "scheduled task XML runs non-elevated only while the user is logged on");
    check(xml.find(L"<Command>" + config.executable.wstring() + L"</Command>") != std::wstring::npos,
          "scheduled task XML points to the AEGIS executable");
    check(xml.find(L"<Arguments>scan ") != std::wstring::npos,
          "scheduled task XML embeds the scan arguments");

    aegis::ScheduledScanConfig escaped = config;
    escaped.executable = root / L"A&B <tools>" / L"aegis.exe";
    escaped.folder = root / L"x&y";
    std::wstring escaped_xml;
    check(aegis::build_scheduled_task_xml(escaped, L"2026-12-31", escaped_xml, error),
          "scheduled task XML builds with special characters");
    check(escaped_xml.find(L"A&amp;B &lt;tools&gt;") != std::wstring::npos &&
              escaped_xml.find(L"x&amp;y") != std::wstring::npos,
          "scheduled task XML escapes paths and arguments");
    check(escaped_xml.find(L"A&B") == std::wstring::npos,
          "scheduled task XML contains no unescaped ampersand path");

    check(!aegis::build_scheduled_task_xml(config, L"2026/12/31", xml, error) && !error.empty(),
          "invalid start date is rejected");
}

void test_jsonl_report(const fs::path& root) {
    check(aegis::json_escape_utf8("a\"b\\c\nd\x01") == "a\\\"b\\\\c\\nd\\u0001", "JSON escaping of control and quote characters");
    check(aegis::json_escape_utf8("ção-文件") == "ção-文件", "Valid UTF-8 passes through unchanged");
    check(aegis::json_escape_utf8(std::string("bad\xFF\xC3")) == "bad\xEF\xBF\xBD\xEF\xBF\xBD",
          "Invalid UTF-8 bytes are replaced so the report stays valid UTF-8");

    aegis::ScanSummary summary;
    aegis::ScanResult first;
    first.path = root / L"pasta ção" / L"amostra-文件.bin";
    first.sha256 = std::string(64, 'a');
    first.verdict = "malicious";
    first.hash_database_label = "Test.Label";
    first.detail = std::string("quote=\" slash=\\ newline=\n tab=\t raw=\xFF end");
    first.quarantined = true;
    first.quarantine_path = root / L"vault" / L"abc.qtn";
    first.pe.is_pe = true;
    first.pe.is_64_bit = true;
    first.pe.heuristic_score = 45;
    first.pe.observations.push_back("obs \"one\"");
    first.signature_status = aegis::SignatureStatus::NotSigned;
    summary.results.push_back(first);

    aegis::ScanResult second;
    second.path = root / L"clean.txt";
    second.sha256 = std::string(64, 'b');
    second.verdict = "no_detection";
    second.detail = "No configured detection matched.";
    summary.results.push_back(second);

    aegis::ScanResult third;
    third.path = root / L"excluded.bin";
    third.verdict = "excluded";
    third.detail = "Excluded by configured path rule; the file was not scanned.";
    summary.results.push_back(third);

    const auto report_path = root / L"relatório-ção.jsonl";
    std::wstring error;
    check(aegis::write_jsonl_report(report_path, summary, error), "JSONL report is written");
    check(error.empty(), "successful report write leaves no error text");
    const std::string text = read_text(report_path);
    std::size_t lines = 0;
    bool each_line_ends_with_lf = true;
    std::size_t cursor = 0;
    while (cursor < text.size()) {
        const std::size_t end = text.find('\n', cursor);
        if (end == std::string::npos) { each_line_ends_with_lf = false; break; }
        ++lines;
        cursor = end + 1;
    }
    check(lines == 3 && each_line_ends_with_lf, "JSONL report has one line per result with LF endings");
    check(text.find("\"verdict\":\"malicious\"") != std::string::npos, "report contains the verdict field");
    check(text.find("\"verdict\":\"no_detection\"") != std::string::npos, "report contains the second verdict");
    check(text.find("\"verdict\":\"excluded\"") != std::string::npos &&
              text.find("\"excluded\":true") != std::string::npos,
          "report serializes the excluded verdict and flag");
    check(text.find("\"excluded\":false") != std::string::npos,
          "report marks non-excluded results as not excluded");
    check(text.find("quote=\\\" slash=\\\\ newline=\\n tab=\\t raw=\xEF\xBF\xBD end") != std::string::npos,
          "report escapes quotes, slashes, newlines and replaces invalid bytes");
    check(text.find('\xFF') == std::string::npos, "report contains no raw invalid UTF-8 byte");
    check(text.find("amostra-文件.bin") != std::string::npos, "report preserves Unicode paths as UTF-8");
    check(text.find("\"authenticode\":\"not_signed\"") != std::string::npos, "report serializes Authenticode status");
    check(text.find("\"pe_heuristic_score\":45") != std::string::npos, "report serializes PE fields");
    check(text.find("\"quarantined\":true") != std::string::npos, "report serializes quarantine state");
    check(text.find("obs \\\"one\\\"") != std::string::npos, "report escapes nested observation text");

    std::wstring write_error;
    check(!aegis::write_jsonl_report(root / L"missing-dir" / L"report.jsonl", summary, write_error),
          "report write into a missing directory fails");
    check(!write_error.empty(), "report write failure carries an error message");
}

void test_optional_real_yara(const fs::path& root) {
    wchar_t yara_buffer[32768]{};
    const DWORD yara_length = GetEnvironmentVariableW(L"AEGIS_TEST_YARA_BIN", yara_buffer, 32768);
    if (yara_length == 0 || yara_length >= 32768) {
        std::cout << "[SKIP] AEGIS_TEST_YARA_BIN is not set; real YARA CLI execution not exercised in this run\n";
        return;
    }
    const fs::path yara_bin(yara_buffer);
    if (!fs::is_regular_file(yara_bin)) {
        check(false, "AEGIS_TEST_YARA_BIN points to an existing executable");
        return;
    }

    const auto rules_file = root / L"real-yara-test.yar";
    const std::string rules_text =
        "rule AEGIS_Real_Yara_Test\n"
        "{\n"
        "    strings:\n"
        "        $token = \"AEGIS-YARA-REAL-TEST-TOKEN-42\"\n"
        "    condition:\n"
        "        $token\n"
        "}\n";
    const auto samples = root / L"samples";
    std::error_code ec;
    fs::create_directories(samples, ec);
    check(!ec, "YARA sample directory created");
    check(write_text(rules_file, rules_text), "temporary YARA rule written");
    const auto matching = samples / L"matching-token.txt";
    const auto clean = samples / L"clean.txt";
    check(write_text(matching, "harmless sample containing AEGIS-YARA-REAL-TEST-TOKEN-42 inside"), "YARA matching sample written");
    check(write_text(clean, "harmless sample without the token"), "YARA clean sample written");

    aegis::HashDatabase database;
    aegis::ScanOptions options;
    options.target = samples;
    options.yara_executable = yara_bin;
    options.yara_rules = rules_file;
    const auto summary = aegis::scan_target(options, database);
    check(summary.errors == 0, "real YARA scan completes without analysis errors");
    check(summary.detections == 1, "real YARA scan reports exactly one detection");
    bool matching_hit = false;
    bool clean_matched = false;
    for (const auto& result : summary.results) {
        if (result.path == matching) {
            matching_hit = result.verdict == "yara_match" && result.yara_match &&
                           std::find(result.yara_rules.begin(), result.yara_rules.end(),
                                     "AEGIS_Real_Yara_Test") != result.yara_rules.end();
        }
        if (result.path == clean) {
            clean_matched = result.verdict == "yara_match" || result.yara_match;
        }
    }
    check(matching_hit, "real YARA CLI reports the matching rule name for the token sample");
    check(!clean_matched, "real YARA CLI does not flag the clean sample");
}

} // namespace

int main() {
    SetConsoleOutputCP(CP_UTF8);
    section("SHA-256", test_sha256);
    section("hash database", test_hash_database);
    section("hash validation", [](const fs::path&) { test_hash_validation(); });
    section("confirmed detection and verdicts", test_confirmed_detection_and_verdicts);
    section("PE valid formats", test_pe_valid_and_formats);
    section("PE truncated and malformed", test_pe_truncated_and_malformed);
    section("PE offsets and overflow", test_pe_offsets_and_overflow);
    section("PE entropy", test_pe_entropy);
    section("Unicode paths", test_unicode_paths);
    section("directory scan rules", test_directory_scan_rules);
    section("path exclusions", test_exclusions);
    section("scheduled scan builders", test_schedule_builders);
    section("optional real YARA CLI", test_optional_real_yara);
    section("JSONL report", test_jsonl_report);

    if (failures != 0) {
        std::cerr << failures << " of " << checks << " test(s) failed.\n";
        return 1;
    }
    std::cout << "All " << checks << " core checks passed.\n";
    return 0;
}
