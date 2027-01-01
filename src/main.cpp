#include "aegis/exclusions.hpp"
#include "aegis/hash.hpp"
#include "aegis/quarantine.hpp"
#include "aegis/report.hpp"
#include "aegis/scanner.hpp"
#include "aegis/schedule.hpp"
#include "aegis/signature.hpp"
#include "aegis/version.hpp"

#include <windows.h>

#include <exception>
#include <filesystem>
#include <iostream>
#include <limits>
#include <string>
#include <system_error>
#include <vector>

namespace {

std::filesystem::path executable_directory() {
    std::wstring buffer(32768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length == 0 || length >= buffer.size()) {
        std::error_code ec;
        const auto current = std::filesystem::current_path(ec);
        return ec ? std::filesystem::path() : current;
    }
    buffer.resize(length);
    return std::filesystem::path(buffer).parent_path();
}

std::string wide_to_utf8(const std::wstring& value) {
    if (value.empty()) return {};
    if (value.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        return "<path-too-long-to-encode>";
    }
    const int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                                           static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return "<encoding-error>";
    std::string output(static_cast<std::size_t>(needed), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                            static_cast<int>(value.size()), output.data(), needed, nullptr, nullptr) <= 0) {
        return "<encoding-error>";
    }
    return output;
}

std::string version_text() {
    return std::string("AEGIS AV ") + aegis::kVersionUtf8;
}

void print_usage() {
    std::cout <<
        version_text() << " - Windows user-mode endpoint scanner\n\n"
        "Usage:\n"
        "  aegis.exe scan <file-or-directory> [options]\n"
        "  aegis.exe hash <file>\n"
        "  aegis.exe restore <quarantine-file.qtn>\n"
        "  aegis.exe schedule install --folder <dir> [options]\n"
        "  aegis.exe schedule status [--task-name <name>]\n"
        "  aegis.exe schedule remove [--task-name <name>]\n"
        "  aegis.exe version\n\n"
        "GUI:\n"
        "  aegis_gui.exe                 Open the graphical scanner, monitor and restore UI\n\n"
        "Options for scan:\n"
        "  --db <file>                 SHA-256 database (default: config\\threats.sha256)\n"
        "  --max-mb <number>           Maximum file size to hash (default: 512)\n"
        "  --yara-bin <yara.exe>       Optional YARA CLI executable\n"
        "  --yara-rules <file>         YARA rules file (required with --yara-bin)\n"
        "  --quarantine               Quarantine confirmed SHA-256 database and YARA matches\n"
        "  --quarantine-dir <dir>      Quarantine directory (default: .\\quarantine next to the exe)\n"
        "  --report <file.jsonl>       Write one UTF-8 JSON object per scanned item\n"
        "  --exclusions <file>         Path exclusion rules (default: config\\exclusions.txt if present)\n"
        "  --no-exclusions             Ignore the default exclusions file\n\n"
        "Options for schedule install:\n"
        "  --folder <dir>              Folder to scan daily (required)\n"
        "  --time <HH:MM>              Local time of day, 24h (default: 03:00)\n"
        "  --report <file.jsonl>       Report path (default: %LOCALAPPDATA%\\AEGIS AV\\scheduled-scan.jsonl)\n"
        "  --db <file>                 SHA-256 database\n"
        "  --quarantine-dir <dir>      Quarantine directory used by the scheduled scan\n"
        "  --no-quarantine             Scheduled scan reports detections without quarantining\n"
        "  --task-name <name>          Task Scheduler name (default: AEGIS AV Scheduled Scan)\n\n"
        "Exit codes: 0 = success / no detections, 10 = confirmed detections, 2 = runtime error,\n"
        "            64 = invalid command line.\n"
        "Quarantine files are encrypted at rest (AES-256-CBC + HMAC-SHA256, key protected by DPAPI).\n"
        "The monitor is User Mode and does not block execution of malware.\n";
}

bool parse_size_mb(const std::wstring& value, unsigned long long& bytes) {
    try {
        std::size_t consumed = 0;
        const unsigned long long mb = std::stoull(value, &consumed);
        if (consumed != value.size() || mb == 0 ||
            mb > (std::numeric_limits<unsigned long long>::max)() / (1024ULL * 1024ULL)) {
            return false;
        }
        bytes = mb * 1024ULL * 1024ULL;
        return true;
    } catch (...) {
        return false;
    }
}

int run_hash(int argc, wchar_t* argv[]) {
    if (argc != 3) {
        print_usage();
        return 64;
    }
    const auto result = aegis::calculate_sha256(argv[2],
        (std::numeric_limits<unsigned long long>::max)());
    if (!result.ok) {
        std::cerr << "Hash failed: " << wide_to_utf8(result.error) << "\n";
        return 2;
    }
    std::cout << result.sha256 << "  " << wide_to_utf8(argv[2]) << "\n";
    return 0;
}

int run_restore(int argc, wchar_t* argv[]) {
    if (argc != 3) {
        print_usage();
        return 64;
    }
    const aegis::RestoreResult restored = aegis::restore_quarantined_file(argv[2]);
    if (!restored.ok) {
        std::cerr << "Restore failed: " << wide_to_utf8(restored.error) << "\n";
        return 2;
    }
    std::cout << "Restored: " << wide_to_utf8(restored.restored_path.wstring()) << "\n";
    if (!restored.error.empty()) {
        std::cerr << "Warning: " << wide_to_utf8(restored.error) << "\n";
    }
    return 0;
}

int run_scan(int argc, wchar_t* argv[]) {
    aegis::ScanOptions options;
    options.target = argv[2];
    const auto app_dir = executable_directory();
    options.hash_database = app_dir / L"config" / L"threats.sha256";
    options.quarantine_directory = app_dir / L"quarantine";

    bool has_yara_binary = false;
    bool has_yara_rules = false;
    bool no_exclusions = false;
    std::filesystem::path exclusions_file;
    bool has_exclusions_file = false;

    for (int index = 3; index < argc; ++index) {
        const std::wstring argument = argv[index];
        auto require_value = [&](const wchar_t* option_name) -> const wchar_t* {
            if (index + 1 >= argc) {
                std::cerr << "Missing value for " << wide_to_utf8(option_name) << "\n";
                return nullptr;
            }
            return argv[++index];
        };

        if (argument == L"--db") {
            const wchar_t* value = require_value(L"--db");
            if (!value) return 64;
            options.hash_database = value;
        } else if (argument == L"--max-mb") {
            const wchar_t* value = require_value(L"--max-mb");
            if (!value) return 64;
            if (!parse_size_mb(value, options.max_file_size_bytes)) {
                std::cerr << "--max-mb must be a positive integer.\n";
                return 64;
            }
        } else if (argument == L"--yara-bin") {
            const wchar_t* value = require_value(L"--yara-bin");
            if (!value) return 64;
            options.yara_executable = value;
            has_yara_binary = true;
        } else if (argument == L"--yara-rules") {
            const wchar_t* value = require_value(L"--yara-rules");
            if (!value) return 64;
            options.yara_rules = value;
            has_yara_rules = true;
        } else if (argument == L"--quarantine") {
            options.quarantine_matches = true;
        } else if (argument == L"--quarantine-dir") {
            const wchar_t* value = require_value(L"--quarantine-dir");
            if (!value) return 64;
            options.quarantine_directory = value;
        } else if (argument == L"--report") {
            const wchar_t* value = require_value(L"--report");
            if (!value) return 64;
            options.report_path = value;
        } else if (argument == L"--exclusions") {
            const wchar_t* value = require_value(L"--exclusions");
            if (!value) return 64;
            exclusions_file = value;
            has_exclusions_file = true;
        } else if (argument == L"--no-exclusions") {
            no_exclusions = true;
        } else {
            std::cerr << "Unknown option: " << wide_to_utf8(argument) << "\n";
            print_usage();
            return 64;
        }
    }

    if (has_yara_binary != has_yara_rules) {
        std::cerr << "--yara-bin and --yara-rules must be provided together.\n";
        return 64;
    }
    if (no_exclusions && has_exclusions_file) {
        std::cerr << "--exclusions and --no-exclusions cannot be combined.\n";
        return 64;
    }

    // Path exclusions: an explicit file, or config\exclusions.txt next to the
    // executable when present. A malformed file is a hard error, never ignored.
    if (!no_exclusions) {
        std::wstring exclusions_error;
        if (has_exclusions_file) {
            if (!aegis::load_exclusions(exclusions_file, options.excluded_paths, exclusions_error)) {
                std::cerr << "Exclusions error: " << wide_to_utf8(exclusions_error) << "\n";
                return 2;
            }
        } else {
            const auto default_exclusions = app_dir / L"config" / L"exclusions.txt";
            std::error_code exists_error;
            if (std::filesystem::exists(default_exclusions, exists_error)) {
                if (!aegis::load_exclusions(default_exclusions, options.excluded_paths, exclusions_error)) {
                    std::cerr << "Exclusions error: " << wide_to_utf8(exclusions_error) << "\n";
                    return 2;
                }
            }
        }
    }

    aegis::HashDatabase database;
    std::wstring database_error;
    if (!aegis::load_hash_database(options.hash_database, database, database_error)) {
        std::cerr << "Database error: " << wide_to_utf8(database_error) << "\n";
        return 2;
    }

    std::cout << version_text() << " | SHA-256 database entries: " << database.size() << "\n";
    if (!options.excluded_paths.empty()) {
        std::cout << "Path exclusions loaded: " << options.excluded_paths.size() << "\n";
    }
    if (options.quarantine_matches) {
        std::cout << "Quarantine is ENABLED for confirmed SHA-256 database and YARA matches only.\n";
    }

    const auto summary = aegis::scan_target(options, database, [](const aegis::ScanResult& item) {
        std::cout << "[" << item.verdict << "] " << wide_to_utf8(item.path.wstring()) << "\n";
        if (!item.sha256.empty()) std::cout << "    SHA-256: " << item.sha256 << "\n";
        if (item.pe.is_pe) {
            std::cout << "    PE review: " << item.pe.heuristic_score << "/100"
                      << " | high-entropy sections: " << item.pe.high_entropy_sections
                      << " | reviewed imports: " << item.pe.suspicious_import_count
                      << " | max sampled entropy: " << item.pe.max_section_entropy << "\n";
        }
        if (item.signature_status != aegis::SignatureStatus::NotApplicable) {
            std::cout << "    Authenticode: " << aegis::to_string(item.signature_status) << "\n";
        }
        if (!item.detail.empty()) std::cout << "    " << item.detail << "\n";
        if (item.quarantined) {
            std::cout << "    Quarantined: " << wide_to_utf8(item.quarantine_path.wstring()) << "\n";
        }
    });

    std::cout << "\nSummary: scanned=" << summary.scanned
              << ", detections=" << summary.detections
              << ", suspicious=" << summary.suspicious
              << ", skipped=" << summary.skipped
              << ", excluded=" << summary.excluded
              << ", errors=" << summary.errors
              << ", quarantined=" << summary.quarantined << "\n";

    if (!options.report_path.empty()) {
        std::wstring report_error;
        if (!aegis::write_jsonl_report(options.report_path, summary, report_error)) {
            std::cerr << "Report error: " << wide_to_utf8(report_error) << "\n";
            return 2;
        }
        std::cout << "JSONL report: " << wide_to_utf8(options.report_path.wstring()) << "\n";
    }

    if (summary.errors > 0) return 2;
    if (summary.detections > 0) return 10;
    return 0;
}

// Runs a system executable (schtasks.exe / cmd.exe style helpers are not used;
// only a pre-built command line is executed) and returns its exit code, or -1.
DWORD run_process(const std::wstring& command_line, const std::filesystem::path& application) {
    std::wstring mutable_command = command_line;
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(application.c_str(), mutable_command.data(), nullptr, nullptr, TRUE, 0,
                        nullptr, nullptr, &startup, &process)) {
        return static_cast<DWORD>(-1);
    }
    WaitForSingleObject(process.hProcess, INFINITE);
    DWORD exit_code = static_cast<DWORD>(-1);
    GetExitCodeProcess(process.hProcess, &exit_code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return exit_code;
}

std::filesystem::path system_executable(const wchar_t* filename) {
    wchar_t system_directory[MAX_PATH + 1]{};
    const UINT length = GetSystemDirectoryW(system_directory, MAX_PATH + 1);
    if (length == 0 || length > MAX_PATH) return std::filesystem::path(filename);
    return std::filesystem::path(std::wstring(system_directory, length)) / filename;
}

bool write_utf16_file(const std::filesystem::path& path, const std::wstring& text, std::wstring& error) {
    HANDLE handle = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        error = L"Cannot create temporary task file (Windows error " +
                std::to_wstring(GetLastError()) + L").";
        return false;
    }
    const unsigned char bom[2] = {0xFF, 0xFE};
    const std::size_t bytes = text.size() * sizeof(wchar_t);
    DWORD written = 0;
    bool ok = WriteFile(handle, bom, 2, &written, nullptr) && written == 2;
    std::size_t offset = 0;
    while (ok && offset < bytes) {
        const DWORD chunk = static_cast<DWORD>((std::min)(bytes - offset, static_cast<std::size_t>(64U * 1024U)));
        ok = WriteFile(handle, reinterpret_cast<const unsigned char*>(text.data()) + offset, chunk,
                       &written, nullptr) && written == chunk;
        offset += written;
    }
    if (ok && !FlushFileBuffers(handle)) ok = false;
    const DWORD write_error = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(handle);
    if (!ok) {
        error = L"Cannot write temporary task file (Windows error " +
                std::to_wstring(write_error) + L").";
        return false;
    }
    return true;
}

int run_schedule(int argc, wchar_t* argv[]) {
    if (argc < 3) {
        print_usage();
        return 64;
    }
    const std::wstring action = argv[2];
    if (action != L"install" && action != L"remove" && action != L"status") {
        std::cerr << "Unknown schedule action: " << wide_to_utf8(action) << "\n";
        print_usage();
        return 64;
    }

    std::wstring task_name = L"AEGIS AV Scheduled Scan";
    std::filesystem::path folder;
    std::filesystem::path report;
    std::filesystem::path database;
    std::filesystem::path quarantine_directory;
    std::wstring time_hhmm = L"03:00";
    bool quarantine = true;
    const auto app_dir = executable_directory();
    quarantine_directory = app_dir / L"quarantine";

    for (int index = 3; index < argc; ++index) {
        const std::wstring argument = argv[index];
        auto require_value = [&](const wchar_t* option_name) -> const wchar_t* {
            if (index + 1 >= argc) {
                std::cerr << "Missing value for " << wide_to_utf8(option_name) << "\n";
                return nullptr;
            }
            return argv[++index];
        };
        if (argument == L"--task-name") {
            const wchar_t* value = require_value(L"--task-name");
            if (!value) return 64;
            task_name = value;
        } else if (argument == L"--folder" && action == L"install") {
            const wchar_t* value = require_value(L"--folder");
            if (!value) return 64;
            folder = value;
        } else if (argument == L"--time" && action == L"install") {
            const wchar_t* value = require_value(L"--time");
            if (!value) return 64;
            time_hhmm = value;
        } else if (argument == L"--report" && action == L"install") {
            const wchar_t* value = require_value(L"--report");
            if (!value) return 64;
            report = value;
        } else if (argument == L"--db" && action == L"install") {
            const wchar_t* value = require_value(L"--db");
            if (!value) return 64;
            database = value;
        } else if (argument == L"--quarantine-dir" && action == L"install") {
            const wchar_t* value = require_value(L"--quarantine-dir");
            if (!value) return 64;
            quarantine_directory = value;
        } else if (argument == L"--no-quarantine" && action == L"install") {
            quarantine = false;
        } else {
            std::cerr << "Unknown option: " << wide_to_utf8(argument) << "\n";
            print_usage();
            return 64;
        }
    }

    if (!aegis::is_valid_task_name(task_name)) {
        std::cerr << "Invalid task name. Use letters, digits, spaces, '_', '-', '.' (max 120 chars).\n";
        return 64;
    }
    const auto schtasks = system_executable(L"schtasks.exe");
    std::error_code absolute_error;

    if (action == L"status") {
        const std::wstring command = aegis::quote_windows_argument(schtasks.wstring()) +
            L" /Query /TN " + aegis::quote_windows_argument(task_name);
        const DWORD exit_code = run_process(command, schtasks);
        if (exit_code == 0) {
            std::cout << "Scheduled task exists: " << wide_to_utf8(task_name) << "\n";
            return 0;
        }
        std::cout << "Scheduled task not found: " << wide_to_utf8(task_name) << "\n";
        return 2;
    }
    if (action == L"remove") {
        const std::wstring command = aegis::quote_windows_argument(schtasks.wstring()) +
            L" /Delete /TN " + aegis::quote_windows_argument(task_name) + L" /F";
        const DWORD exit_code = run_process(command, schtasks);
        if (exit_code != 0) {
            std::cerr << "Could not remove scheduled task (schtasks exit code " << exit_code << ").\n";
            return 2;
        }
        std::cout << "Scheduled task removed: " << wide_to_utf8(task_name) << "\n";
        return 0;
    }

    // install
    if (folder.empty()) {
        std::cerr << "--folder is required for schedule install.\n";
        return 64;
    }
    std::error_code folder_error;
    folder = std::filesystem::absolute(folder, folder_error);
    if (folder_error || !std::filesystem::is_directory(folder)) {
        std::cerr << "Folder does not exist or is not a directory: " << wide_to_utf8(folder.wstring()) << "\n";
        return 64;
    }
    if (!aegis::is_valid_daily_time(time_hhmm)) {
        std::cerr << "--time must use 24-hour HH:MM format (00:00 through 23:59).\n";
        return 64;
    }
    if (report.empty()) {
        wchar_t local_app_data[MAX_PATH + 1]{};
        const DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", local_app_data, MAX_PATH + 1);
        if (length > 0 && length <= MAX_PATH) {
            report = std::filesystem::path(local_app_data) / L"AEGIS AV" / L"scheduled-scan.jsonl";
        } else {
            report = app_dir / L"aegis-scheduled-scan.jsonl";
        }
    } else {
        report = std::filesystem::absolute(report, absolute_error);
        if (absolute_error) {
            std::cerr << "Invalid report path.\n";
            return 64;
        }
    }
    if (!database.empty()) {
        database = std::filesystem::absolute(database, absolute_error);
        if (absolute_error) {
            std::cerr << "Invalid database path.\n";
            return 64;
        }
    }
    quarantine_directory = std::filesystem::absolute(quarantine_directory, absolute_error);
    if (absolute_error) {
        std::cerr << "Invalid quarantine directory path.\n";
        return 64;
    }

    aegis::ScheduledScanConfig config;
    config.executable = app_dir / L"aegis.exe";
    config.folder = folder;
    config.report = report;
    config.database = database;
    config.quarantine_directory = quarantine_directory;
    config.quarantine = quarantine;
    config.time_hhmm = time_hhmm;

    SYSTEMTIME now{};
    GetLocalTime(&now);
    wchar_t date_buffer[16]{};
    const int date_length = std::swprintf(date_buffer, 16, L"%04u-%02u-%02u",
                                          static_cast<unsigned int>(now.wYear),
                                          static_cast<unsigned int>(now.wMonth),
                                          static_cast<unsigned int>(now.wDay));
    if (date_length <= 0) {
        std::cerr << "Cannot determine the current date.\n";
        return 2;
    }

    std::wstring xml;
    std::wstring build_error;
    if (!aegis::build_scheduled_task_xml(config, date_buffer, xml, build_error)) {
        std::cerr << "Scheduled task configuration error: " << wide_to_utf8(build_error) << "\n";
        return 2;
    }
    const std::wstring arguments = aegis::build_scan_action_arguments(config, build_error);

    wchar_t temp_directory[MAX_PATH + 1]{};
    const DWORD temp_length = GetTempPathW(MAX_PATH + 1, temp_directory);
    if (temp_length == 0 || temp_length > MAX_PATH) {
        std::cerr << "Cannot determine the temporary directory.\n";
        return 2;
    }
    const std::wstring temp_task_file = std::wstring(temp_directory) + L"aegis-schedule-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()) + L".xml";
    std::wstring write_error;
    if (!write_utf16_file(temp_task_file, xml, write_error)) {
        std::cerr << "Task file error: " << wide_to_utf8(write_error) << "\n";
        return 2;
    }

    const std::wstring command = aegis::quote_windows_argument(schtasks.wstring()) +
        L" /Create /TN " + aegis::quote_windows_argument(task_name) +
        L" /XML " + aegis::quote_windows_argument(temp_task_file) + L" /F";
    const DWORD exit_code = run_process(command, schtasks);
    DeleteFileW(temp_task_file.c_str());
    if (exit_code != 0) {
        std::cerr << "schtasks failed to register the scheduled scan (exit code " << exit_code << ").\n";
        return 2;
    }
    std::cout << "Scheduled task installed: " << wide_to_utf8(task_name) << "\n"
              << "  Daily at: " << wide_to_utf8(time_hhmm) << " (local time, only while the user is logged on)\n"
              << "  Command: " << wide_to_utf8(config.executable.wstring()) << " " << wide_to_utf8(arguments) << "\n";
    return 0;
}

int run(int argc, wchar_t* argv[]) {
    if (argc < 2) {
        print_usage();
        return 64;
    }
    const std::wstring command = argv[1];
    if (command == L"version" || command == L"--version") {
        std::cout << version_text() << "\n";
        return 0;
    }
    if (command == L"--help" || command == L"help" || command == L"-h") {
        print_usage();
        return 0;
    }
    if (command == L"hash") return run_hash(argc, argv);
    if (command == L"restore") return run_restore(argc, argv);
    if (command == L"schedule") return run_schedule(argc, argv);
    if (command == L"scan" && argc >= 3) return run_scan(argc, argv);

    print_usage();
    return 64;
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    // Emit UTF-8 consistently for redirected output and Windows consoles.
    SetConsoleOutputCP(CP_UTF8);
    try {
        return run(argc, argv);
    } catch (const std::bad_alloc&) {
        std::cerr << "Fatal error: out of memory.\n";
        return 2;
    } catch (const std::exception& exception) {
        std::cerr << "Fatal error: " << exception.what() << "\n";
        return 2;
    } catch (...) {
        std::cerr << "Fatal error: unknown exception.\n";
        return 2;
    }
}
