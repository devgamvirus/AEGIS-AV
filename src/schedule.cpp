#include "aegis/schedule.hpp"

#include <exception>

namespace aegis {
namespace {

bool is_absolute_local_path(const std::filesystem::path& path) {
    return !path.empty() && path.is_absolute() && !path.root_name().empty();
}

} // namespace

bool is_valid_daily_time(const std::wstring& hhmm) {
    if (hhmm.size() != 5 || hhmm[2] != L':') return false;
    auto digit = [](wchar_t ch) { return ch >= L'0' && ch <= L'9'; };
    if (!digit(hhmm[0]) || !digit(hhmm[1]) || !digit(hhmm[3]) || !digit(hhmm[4])) return false;
    const int hours = (hhmm[0] - L'0') * 10 + (hhmm[1] - L'0');
    const int minutes = (hhmm[3] - L'0') * 10 + (hhmm[4] - L'0');
    return hours >= 0 && hours <= 23 && minutes >= 0 && minutes <= 59;
}

bool is_valid_task_name(const std::wstring& name) {
    if (name.empty() || name.size() > 120) return false;
    if (name.front() == L' ' || name.back() == L' ') return false;
    for (const wchar_t ch : name) {
        const bool allowed = (ch >= L'0' && ch <= L'9') || (ch >= L'a' && ch <= L'z') ||
                             (ch >= L'A' && ch <= L'Z') || ch == L' ' || ch == L'_' ||
                             ch == L'-' || ch == L'.';
        if (!allowed) return false;
    }
    return true;
}

std::wstring quote_windows_argument(const std::wstring& argument) {
    std::wstring quoted;
    quoted.push_back(L'"');
    std::size_t backslashes = 0;
    for (const wchar_t ch : argument) {
        if (ch == L'\\') {
            ++backslashes;
        } else if (ch == L'"') {
            quoted.append(backslashes * 2 + 1, L'\\');
            quoted.push_back(L'"');
            backslashes = 0;
        } else {
            quoted.append(backslashes, L'\\');
            backslashes = 0;
            quoted.push_back(ch);
        }
    }
    // Backslashes immediately before the closing quote must be escaped so they
    // do not escape the quote itself.
    quoted.append(backslashes * 2, L'\\');
    quoted.push_back(L'"');
    return quoted;
}

std::wstring xml_escape(const std::wstring& value) {
    std::wstring escaped;
    escaped.reserve(value.size() + 16);
    for (const wchar_t ch : value) {
        switch (ch) {
        case L'&': escaped += L"&amp;"; break;
        case L'<': escaped += L"&lt;"; break;
        case L'>': escaped += L"&gt;"; break;
        case L'"': escaped += L"&quot;"; break;
        case L'\'': escaped += L"&apos;"; break;
        default:
            // Control characters are not valid in XML 1.0 text. Task paths never
            // need them; replace rather than emit malformed XML.
            if (ch < 0x20 && ch != L'\t' && ch != L'\n' && ch != L'\r') escaped.push_back(L'?');
            else escaped.push_back(ch);
        }
    }
    return escaped;
}

std::wstring build_scan_action_arguments(const ScheduledScanConfig& config, std::wstring& error) {
    error.clear();
    if (!is_absolute_local_path(config.executable)) {
        error = L"Scheduled scan requires an absolute executable path.";
        return {};
    }
    if (!is_absolute_local_path(config.folder)) {
        error = L"Scheduled scan requires an absolute folder path.";
        return {};
    }
    if (!is_absolute_local_path(config.report)) {
        error = L"Scheduled scan requires an absolute report path.";
        return {};
    }
    if (!is_valid_daily_time(config.time_hhmm)) {
        error = L"Scheduled scan time must use 24-hour HH:MM format.";
        return {};
    }
    if (config.quarantine && !is_absolute_local_path(config.quarantine_directory)) {
        error = L"Scheduled scan quarantine requires an absolute quarantine directory.";
        return {};
    }
    if (!config.database.empty() && !is_absolute_local_path(config.database)) {
        error = L"Scheduled scan database path must be absolute.";
        return {};
    }

    std::wstring arguments = L"scan " + quote_windows_argument(config.folder.wstring()) +
                             L" --report " + quote_windows_argument(config.report.wstring());
    if (!config.database.empty()) {
        arguments += L" --db " + quote_windows_argument(config.database.wstring());
    }
    if (config.quarantine) {
        arguments += L" --quarantine --quarantine-dir " +
                     quote_windows_argument(config.quarantine_directory.wstring());
    }
    return arguments;
}

bool build_scheduled_task_xml(const ScheduledScanConfig& config,
                              const std::wstring& start_date,
                              std::wstring& xml,
                              std::wstring& error) {
    xml.clear();
    const std::wstring arguments = build_scan_action_arguments(config, error);
    if (arguments.empty()) return false;
    // Validate the date "YYYY-MM-DD" and time so the StartBoundary is well formed.
    if (start_date.size() != 10 || start_date[4] != L'-' || start_date[7] != L'-') {
        error = L"start_date must use YYYY-MM-DD format.";
        return false;
    }
    for (std::size_t index = 0; index < start_date.size(); ++index) {
        if (index == 4 || index == 7) continue;
        if (start_date[index] < L'0' || start_date[index] > L'9') {
            error = L"start_date must use YYYY-MM-DD format.";
            return false;
        }
    }

    xml.reserve(2048);
    xml += L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n";
    xml += L"<Task version=\"1.4\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n";
    xml += L"  <RegistrationInfo>\r\n";
    xml += L"    <Description>AEGIS AV daily scheduled folder scan (user mode)</Description>\r\n";
    xml += L"  </RegistrationInfo>\r\n";
    xml += L"  <Triggers>\r\n";
    xml += L"    <CalendarTrigger>\r\n";
    xml += L"      <StartBoundary>" + xml_escape(start_date) + L"T" +
           xml_escape(config.time_hhmm) + L":00</StartBoundary>\r\n";
    xml += L"      <Enabled>true</Enabled>\r\n";
    xml += L"      <ScheduleByDay>\r\n";
    xml += L"        <DaysInterval>1</DaysInterval>\r\n";
    xml += L"      </ScheduleByDay>\r\n";
    xml += L"    </CalendarTrigger>\r\n";
    xml += L"  </Triggers>\r\n";
    xml += L"  <Principals>\r\n";
    xml += L"    <Principal id=\"Author\">\r\n";
    xml += L"      <LogonType>InteractiveToken</LogonType>\r\n";
    xml += L"      <RunLevel>LeastPrivilege</RunLevel>\r\n";
    xml += L"    </Principal>\r\n";
    xml += L"  </Principals>\r\n";
    xml += L"  <Settings>\r\n";
    xml += L"    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n";
    xml += L"    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n";
    xml += L"    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n";
    xml += L"    <AllowHardTerminate>true</AllowHardTerminate>\r\n";
    xml += L"    <StartWhenAvailable>true</StartWhenAvailable>\r\n";
    xml += L"    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n";
    xml += L"    <IdleSettings>\r\n";
    xml += L"      <StopOnIdleEnd>false</StopOnIdleEnd>\r\n";
    xml += L"      <RestartOnIdle>false</RestartOnIdle>\r\n";
    xml += L"    </IdleSettings>\r\n";
    xml += L"    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n";
    xml += L"    <Enabled>true</Enabled>\r\n";
    xml += L"    <Hidden>false</Hidden>\r\n";
    xml += L"    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n";
    xml += L"    <WakeToRun>false</WakeToRun>\r\n";
    xml += L"    <ExecutionTimeLimit>PT4H</ExecutionTimeLimit>\r\n";
    xml += L"    <Priority>7</Priority>\r\n";
    xml += L"  </Settings>\r\n";
    xml += L"  <Actions Context=\"Author\">\r\n";
    xml += L"    <Exec>\r\n";
    xml += L"      <Command>" + xml_escape(config.executable.wstring()) + L"</Command>\r\n";
    xml += L"      <Arguments>" + xml_escape(arguments) + L"</Arguments>\r\n";
    xml += L"    </Exec>\r\n";
    xml += L"  </Actions>\r\n";
    xml += L"</Task>\r\n";
    return true;
}

} // namespace aegis
