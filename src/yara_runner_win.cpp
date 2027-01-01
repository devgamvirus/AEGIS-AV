#include "aegis/yara_runner.hpp"

#include <windows.h>

#include <algorithm>
#include <cwctype>
#include <string>

namespace aegis {
namespace {

std::wstring quote_argument(const std::wstring& value) {
    if (!value.empty() && value.find_first_of(L" \t\n\v\"") == std::wstring::npos) return value;
    std::wstring quoted = L"\"";
    std::size_t backslashes = 0;
    for (const wchar_t ch : value) {
        if (ch == L'\\') {
            ++backslashes;
            continue;
        }
        if (ch == L'\"') {
            quoted.append(backslashes * 2 + 1, L'\\');
            quoted.push_back(L'\"');
            backslashes = 0;
            continue;
        }
        quoted.append(backslashes, L'\\');
        backslashes = 0;
        quoted.push_back(ch);
    }
    quoted.append(backslashes * 2, L'\\');
    quoted.push_back(L'\"');
    return quoted;
}

std::wstring windows_error(DWORD code) {
    return L"Windows error " + std::to_wstring(code);
}

} // namespace

YaraResult run_yara_cli(const std::filesystem::path& yara_executable,
                        const std::filesystem::path& rules,
                        const std::filesystem::path& target,
                        unsigned int timeout_seconds) {
    YaraResult result;
    if (!std::filesystem::is_regular_file(yara_executable)) {
        result.error = L"YARA executable does not exist or is not a file: " + yara_executable.wstring();
        return result;
    }
    if (!std::filesystem::exists(rules)) {
        result.error = L"YARA rules path does not exist: " + rules.wstring();
        return result;
    }

    SECURITY_ATTRIBUTES security{};
    security.nLength = sizeof(security);
    security.bInheritHandle = TRUE;

    HANDLE read_pipe_raw = nullptr;
    HANDLE write_pipe_raw = nullptr;
    if (!CreatePipe(&read_pipe_raw, &write_pipe_raw, &security, 0)) {
        result.error = L"CreatePipe failed: " + windows_error(GetLastError());
        return result;
    }
    if (!SetHandleInformation(read_pipe_raw, HANDLE_FLAG_INHERIT, 0)) {
        CloseHandle(read_pipe_raw);
        CloseHandle(write_pipe_raw);
        result.error = L"SetHandleInformation failed: " + windows_error(GetLastError());
        return result;
    }
    // A GUI-subsystem process may not have a valid standard input handle, and
    // CreateProcess fails when STARTF_USESTDHANDLES points at an invalid handle.
    // Feed the child an explicit NUL device instead.
    HANDLE nul_input = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   &security, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);

    std::wstring command = quote_argument(yara_executable.wstring()) + L" " +
                           quote_argument(rules.wstring()) + L" " +
                           quote_argument(target.wstring());
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    startup.wShowWindow = SW_HIDE;
    startup.hStdInput = nul_input != INVALID_HANDLE_VALUE ? nul_input : GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = write_pipe_raw;
    startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);

    PROCESS_INFORMATION process{};
    const BOOL created = CreateProcessW(yara_executable.c_str(), command.data(), nullptr, nullptr,
                                        TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process);
    CloseHandle(write_pipe_raw);
    if (nul_input != INVALID_HANDLE_VALUE) CloseHandle(nul_input);
    if (!created) {
        CloseHandle(read_pipe_raw);
        result.error = L"Could not start YARA: " + windows_error(GetLastError());
        return result;
    }

    const ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(timeout_seconds) * 1000ULL;
    std::string output;
    bool timed_out = false;
    for (;;) {
        DWORD available = 0;
        if (PeekNamedPipe(read_pipe_raw, nullptr, 0, nullptr, &available, nullptr) && available > 0) {
            char buffer[4096];
            DWORD bytes_read = 0;
            const DWORD amount = std::min<DWORD>(available, sizeof(buffer));
            if (ReadFile(read_pipe_raw, buffer, amount, &bytes_read, nullptr) && bytes_read > 0) {
                if (output.size() < 256U * 1024U) {
                    const std::size_t keep = std::min<std::size_t>(bytes_read, 256U * 1024U - output.size());
                    output.append(buffer, keep);
                }
            }
        }

        const DWORD wait = WaitForSingleObject(process.hProcess, 50);
        if (wait == WAIT_OBJECT_0) break;
        if (wait == WAIT_FAILED) {
            TerminateProcess(process.hProcess, 2);
            result.error = L"Waiting for YARA failed: " + windows_error(GetLastError());
            break;
        }
        if (GetTickCount64() > deadline) {
            timed_out = true;
            TerminateProcess(process.hProcess, 3);
            (void)WaitForSingleObject(process.hProcess, 2000);
            break;
        }
    }

    // Drain any bytes already buffered after the child exits.
    for (;;) {
        DWORD available = 0;
        if (!PeekNamedPipe(read_pipe_raw, nullptr, 0, nullptr, &available, nullptr) || available == 0) break;
        char buffer[4096];
        DWORD bytes_read = 0;
        const DWORD amount = std::min<DWORD>(available, sizeof(buffer));
        if (!ReadFile(read_pipe_raw, buffer, amount, &bytes_read, nullptr) || bytes_read == 0) break;
        if (output.size() < 256U * 1024U) {
            const std::size_t keep = std::min<std::size_t>(bytes_read, 256U * 1024U - output.size());
            output.append(buffer, keep);
        }
    }

    DWORD exit_code = 0;
    const BOOL got_exit_code = GetExitCodeProcess(process.hProcess, &exit_code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    CloseHandle(read_pipe_raw);

    if (timed_out) {
        result.error = L"YARA scan timed out after " + std::to_wstring(timeout_seconds) + L" seconds.";
        return result;
    }
    if (!result.error.empty()) return result;
    if (!got_exit_code) {
        result.error = L"Could not obtain YARA exit code: " + windows_error(GetLastError());
        return result;
    }
    if (exit_code != 0) {
        result.error = L"YARA exited with code " + std::to_wstring(exit_code) + L". Check the rule file and YARA version.";
        return result;
    }

    std::size_t start = 0;
    while (start < output.size()) {
        const std::size_t end = output.find_first_of("\r\n", start);
        const std::string line = output.substr(start, end == std::string::npos ? std::string::npos : end - start);
        const auto first = line.find_first_not_of(" \t");
        if (first != std::string::npos) {
            const auto token_end = line.find_first_of(" \t", first);
            result.rule_names.push_back(line.substr(first, token_end == std::string::npos
                                                            ? std::string::npos
                                                            : token_end - first));
        }
        if (end == std::string::npos) break;
        start = end + 1;
        while (start < output.size() && (output[start] == '\r' || output[start] == '\n')) ++start;
    }

    std::sort(result.rule_names.begin(), result.rule_names.end());
    result.rule_names.erase(std::unique(result.rule_names.begin(), result.rule_names.end()), result.rule_names.end());
    result.matched = !result.rule_names.empty();
    result.ok = true;
    return result;
}

} // namespace aegis
