#pragma once

#include <filesystem>
#include <string>

namespace aegis {

// Parameters for a daily Windows Task Scheduler scan. The task is registered
// through schtasks.exe (no admin rights required for a least-privilege task
// that runs only while the user is logged on) and executes:
//   aegis.exe scan "<folder>" --report "<report>" [--quarantine --quarantine-dir <dir>] [--db <db>]
struct ScheduledScanConfig {
    std::filesystem::path executable;
    std::filesystem::path folder;
    std::filesystem::path report;
    std::filesystem::path database;
    std::filesystem::path quarantine_directory;
    bool quarantine{true};
    std::wstring time_hhmm{L"03:00"};
};

// Accepts "HH:MM" in 24-hour format (00:00 through 23:59).
bool is_valid_daily_time(const std::wstring& hhmm);

// Task names passed to schtasks: letters, digits, spaces, '_', '-', '.', max 120 chars.
bool is_valid_task_name(const std::wstring& name);

// Quotes one argument according to the Windows command-line parsing rules
// (CommandLineToArgvW / CreateProcess).
std::wstring quote_windows_argument(const std::wstring& argument);

// Escapes XML text/attribute content.
std::wstring xml_escape(const std::wstring& value);

// Builds the argument list for "aegis.exe". Returns an empty string and fills
// `error` when required fields are missing or invalid.
std::wstring build_scan_action_arguments(const ScheduledScanConfig& config, std::wstring& error);

// Builds a UTF-16 Task Scheduler 1.4 XML definition with a daily trigger at
// config.time_hhmm starting on `start_date` ("YYYY-MM-DD"). Returns false and
// fills `error` when the configuration is invalid.
bool build_scheduled_task_xml(const ScheduledScanConfig& config,
                              const std::wstring& start_date,
                              std::wstring& xml,
                              std::wstring& error);

} // namespace aegis
