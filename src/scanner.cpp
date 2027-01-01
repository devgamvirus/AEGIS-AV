#include "aegis/scanner.hpp"

#include "aegis/exclusions.hpp"
#include "aegis/hash.hpp"
#include "aegis/pe_analyzer.hpp"
#include "aegis/quarantine.hpp"
#include "aegis/signature.hpp"
#include "aegis/version.hpp"
#include "aegis/yara_runner.hpp"

#include "path_util.hpp"

#include <windows.h>

#include <algorithm>
#include <exception>
#include <limits>
#include <string_view>
#include <system_error>
#include <utility>

namespace {
static_assert(std::string_view(aegis::kVersionUtf8) == std::string_view(AEGIS_CMAKE_VERSION),
              "include/aegis/version.hpp and CMakeLists.txt project(VERSION) are out of sync.");
}

namespace aegis {
namespace {

std::string to_utf8(const std::wstring& value) {
    if (value.empty()) return {};
    if (value.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        return "<path too long to convert>";
    }
    const int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                                           static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return "<UTF-8 conversion failed>";
    std::string output(static_cast<std::size_t>(needed), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                            static_cast<int>(value.size()), output.data(), needed, nullptr, nullptr) <= 0) {
        return "<UTF-8 conversion failed>";
    }
    return output;
}

using detail::is_reparse_point;
using detail::is_same_or_child_path;

std::string join_details(const std::vector<std::string>& parts) {
    std::string output;
    for (const auto& part : parts) {
        if (!output.empty()) output += "; ";
        output += part;
    }
    return output;
}

bool cancelled(const ScanOptions& options) {
    return options.cancel != nullptr && options.cancel->load();
}

ScanResult scan_failure(const std::filesystem::path& file, std::string detail) {
    ScanResult result;
    result.path = file;
    result.verdict = "scan_error";
    result.detail = std::move(detail);
    return result;
}

ScanResult scan_cancelled(const std::filesystem::path& file) {
    ScanResult result;
    result.path = file;
    result.skipped = true;
    result.verdict = "skipped";
    result.detail = "Scan cancelled before this file was fully analyzed.";
    return result;
}

ScanResult scan_one_file(const std::filesystem::path& file,
                         const ScanOptions& options,
                         const HashDatabase& database);

ScanResult scan_excluded(const std::filesystem::path& file) {
    ScanResult result;
    result.path = file;
    result.verdict = "excluded";
    result.detail = "Excluded by configured path rule; the file was not scanned.";
    return result;
}

ScanResult scan_one_file_guarded(const std::filesystem::path& file,
                                 const ScanOptions& options,
                                 const HashDatabase& database,
                                 bool exclusion_checked = false) {
    if (cancelled(options)) return scan_cancelled(file);
    if (!exclusion_checked && is_path_excluded(file, options.excluded_paths)) return scan_excluded(file);
    try {
        return scan_one_file(file, options, database);
    } catch (const std::bad_alloc&) {
        return scan_failure(file, "Out of memory while scanning the file.");
    } catch (const std::exception& exception) {
        return scan_failure(file, std::string("Unhandled scan exception: ") + exception.what());
    } catch (...) {
        return scan_failure(file, "Unhandled scan exception.");
    }
}

ScanResult scan_one_file(const std::filesystem::path& file,
                         const ScanOptions& options,
                         const HashDatabase& database) {
    ScanResult result;
    result.path = file;

    std::error_code file_error;
    const auto file_size = std::filesystem::file_size(file, file_error);
    if (file_error) {
        result.detail = "Cannot read file size (missing, locked or inaccessible file).";
        result.transient_error = true;
        return result;
    }
    if (file_size > options.max_file_size_bytes) {
        result.skipped = true;
        result.verdict = "skipped";
        result.detail = "File exceeds configured maximum size.";
        return result;
    }

    const HashResult hash = calculate_sha256(file, options.max_file_size_bytes, options.cancel);
    if (!hash.ok) {
        if (cancelled(options)) return scan_cancelled(file);
        result.detail = "SHA-256 failed: ";
        result.detail += to_utf8(hash.error);
        // Sharing violations, files still being written, and files that changed
        // mid-hash are transient conditions that callers may retry.
        result.transient_error = true;
        return result;
    }
    result.sha256 = hash.sha256;

    if (const auto label = database.lookup(result.sha256)) {
        result.hash_database_label = *label;
    }

    result.pe = analyze_pe(file);
    if (result.pe.is_pe) {
        const SignatureResult signature = verify_authenticode(file);
        result.signature_status = signature.status;
        result.signature_detail = signature.detail;
    }

    bool yara_error = false;
    std::string yara_error_text;
    if (!options.yara_executable.empty() && !options.yara_rules.empty()) {
        const YaraResult yara = run_yara_cli(options.yara_executable, options.yara_rules, file);
        if (yara.ok) {
            result.yara_match = yara.matched;
            result.yara_rules = yara.rule_names;
        } else {
            yara_error = true;
            yara_error_text = to_utf8(yara.error);
        }
    }

    if (!result.hash_database_label.empty()) {
        result.verdict = "malicious";
        result.detail = "SHA-256 database match: " + result.hash_database_label;
    } else if (result.yara_match) {
        result.verdict = "yara_match";
        result.detail = "YARA rule match: " + join_details(result.yara_rules);
    } else if (result.pe.is_pe && result.pe.heuristic_score >= 40) {
        result.verdict = "suspicious";
        result.detail = "PE heuristic score " + std::to_string(result.pe.heuristic_score) + "/100; manual review recommended.";
    } else {
        result.verdict = "no_detection";
        result.detail = "No configured detection matched. This is not a guarantee that the file is safe.";
    }

    if (yara_error && result.verdict == "no_detection") {
        result.verdict = "analysis_incomplete";
        result.detail = "YARA was configured but failed, so this file was not classified as clean. " +
                        result.detail + " | YARA: " + yara_error_text;
    } else if (yara_error) {
        result.detail += " | YARA unavailable for this file: " + yara_error_text;
    }

    // Only confirmed detections (exact SHA-256 database match or configured YARA
    // match) may trigger quarantine. Heuristic suspicion never does.
    if (options.quarantine_matches &&
        (!result.hash_database_label.empty() || result.yara_match)) {
        const std::string reason = !result.hash_database_label.empty()
            ? "SHA-256 database match: " + result.hash_database_label
            : "YARA match: " + join_details(result.yara_rules);
        const QuarantineResult quarantine = quarantine_file(file, options.quarantine_directory,
                                                             result.sha256, reason);
        if (quarantine.ok) {
            result.quarantined = true;
            result.quarantine_path = quarantine.destination;
            if (!quarantine.error.empty()) {
                result.detail += " | " + to_utf8(quarantine.error);
            }
        } else {
            result.detail += " | Quarantine failed: ";
            result.detail += to_utf8(quarantine.error);
        }
    }

    if (result.pe.is_pe && !result.pe.observations.empty()) {
        result.detail += " | PE observations: " + join_details(result.pe.observations);
    }
    if (result.signature_status != SignatureStatus::NotApplicable && !result.signature_detail.empty()) {
        result.detail += " | Authenticode: ";
        result.detail += result.signature_detail;
    }
    return result;
}

void emit_result(ScanSummary& summary, const ScanResult& result, const ScanCallback& callback) {
    summary.results.push_back(result);
    if (result.verdict == "excluded") ++summary.excluded;
    else if (result.skipped) ++summary.skipped;
    else if (result.verdict == "scan_error" || result.verdict == "analysis_incomplete") ++summary.errors;
    else ++summary.scanned;
    if (result.verdict == "malicious" || result.verdict == "yara_match") ++summary.detections;
    else if (result.verdict == "suspicious") ++summary.suspicious;
    if (result.quarantined) ++summary.quarantined;
    if (callback) {
        try {
            callback(summary.results.back());
        } catch (...) {
            // A throwing callback must not abort the scan or corrupt the summary.
        }
    }
}

ScanSummary scan_target_impl(const ScanOptions& options,
                             const HashDatabase& database,
                             const ScanCallback& callback) {
    ScanSummary summary;
    std::error_code error;
    const auto status = std::filesystem::symlink_status(options.target, error);
    if (error || !std::filesystem::exists(status)) {
        ScanResult failed;
        failed.path = options.target;
        failed.detail = "Target does not exist or cannot be accessed.";
        failed.transient_error = true;
        emit_result(summary, failed, callback);
        return summary;
    }
    if (std::filesystem::is_symlink(status) || is_reparse_point(options.target)) {
        ScanResult skipped;
        skipped.path = options.target;
        skipped.verdict = "skipped";
        skipped.skipped = true;
        skipped.detail = "Reparse points and symbolic links are not followed by this scanner.";
        emit_result(summary, skipped, callback);
        return summary;
    }

    if (std::filesystem::is_regular_file(status)) {
        emit_result(summary, scan_one_file_guarded(options.target, options, database), callback);
        return summary;
    }
    if (!std::filesystem::is_directory(status)) {
        ScanResult skipped;
        skipped.path = options.target;
        skipped.verdict = "skipped";
        skipped.skipped = true;
        skipped.detail = "Target is not a regular file or directory.";
        emit_result(summary, skipped, callback);
        return summary;
    }
    if (is_path_excluded(options.target, options.excluded_paths)) {
        // The requested root directory itself is excluded: suppress the whole
        // subtree and report the exclusion instead of scanning its children.
        emit_result(summary, scan_excluded(options.target), callback);
        return summary;
    }

    std::filesystem::recursive_directory_iterator iterator(
        options.target, std::filesystem::directory_options::skip_permission_denied, error);
    const std::filesystem::recursive_directory_iterator end;
    if (error) {
        ScanResult failed;
        failed.path = options.target;
        failed.detail = "Cannot enumerate target directory.";
        emit_result(summary, failed, callback);
        return summary;
    }

    while (iterator != end) {
        if (cancelled(options)) break;
        const auto current = iterator->path();
        std::error_code entry_error;
        const auto entry_status = iterator->symlink_status(entry_error);

        if (!options.quarantine_directory.empty() &&
            is_same_or_child_path(current, options.quarantine_directory)) {
            if (std::filesystem::is_directory(entry_status)) {
                std::error_code directory_error;
                if (iterator->is_directory(directory_error)) iterator.disable_recursion_pending();
            }
            error.clear();
            iterator.increment(error);
            if (error) error.clear();
            continue;
        }

        if (is_path_excluded(current, options.excluded_paths)) {
            if (std::filesystem::is_directory(entry_status)) {
                std::error_code directory_error;
                if (iterator->is_directory(directory_error)) iterator.disable_recursion_pending();
            } else if (!entry_error && std::filesystem::is_regular_file(entry_status)) {
                emit_result(summary, scan_excluded(current), callback);
            }
        } else if (!entry_error && (std::filesystem::is_symlink(entry_status) || is_reparse_point(current))) {
            if (std::filesystem::is_directory(entry_status)) {
                std::error_code directory_error;
                if (iterator->is_directory(directory_error)) iterator.disable_recursion_pending();
            }
        } else if (!entry_error && std::filesystem::is_regular_file(entry_status)) {
            emit_result(summary, scan_one_file_guarded(current, options, database, true), callback);
        }

        error.clear();
        iterator.increment(error);
        if (error) {
            ScanResult iteration_error;
            iteration_error.path = current;
            iteration_error.detail = "Directory enumeration failed: " + error.message();
            emit_result(summary, iteration_error, callback);
            error.clear();
        }
    }

    return summary;
}

} // namespace

bool load_hash_database(const std::filesystem::path& path,
                        HashDatabase& database,
                        std::wstring& error) {
    try {
        return database.load(path, error);
    } catch (const std::bad_alloc&) {
        error = L"Out of memory while loading the hash database.";
        return false;
    } catch (const std::exception& exception) {
        error = L"Unexpected error while loading the hash database: ";
        error += std::wstring(exception.what(), exception.what() + std::char_traits<char>::length(exception.what()));
        return false;
    }
}

ScanSummary scan_target(const ScanOptions& options,
                        const HashDatabase& database,
                        const ScanCallback& callback) {
    try {
        return scan_target_impl(options, database, callback);
    } catch (const std::bad_alloc&) {
        ScanSummary summary;
        summary.errors = 1;
        ScanResult failed;
        failed.path = options.target;
        failed.verdict = "scan_error";
        failed.detail = "Out of memory while enumerating the scan target.";
        summary.results.push_back(std::move(failed));
        return summary;
    } catch (const std::exception& exception) {
        ScanSummary summary;
        summary.errors = 1;
        ScanResult failed;
        failed.path = options.target;
        failed.verdict = "scan_error";
        failed.detail = std::string("Unhandled scan exception: ") + exception.what();
        summary.results.push_back(std::move(failed));
        return summary;
    } catch (...) {
        ScanSummary summary;
        summary.errors = 1;
        ScanResult failed;
        failed.path = options.target;
        failed.verdict = "scan_error";
        failed.detail = "Unhandled scan exception.";
        summary.results.push_back(std::move(failed));
        return summary;
    }
}

} // namespace aegis
