#include "aegis/exclusions.hpp"
#include "aegis/quarantine.hpp"
#include "aegis/scanner.hpp"
#include "aegis/version.hpp"
#include "aegis/watcher.hpp"

#include <windows.h>
#include <commdlg.h>
#include <objbase.h>
#include <shellapi.h>
#include <shobjidl.h>

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <memory>
#include <new>
#include <string>
#include <system_error>
#include <thread>
#include <utility>

namespace {

constexpr wchar_t kWindowClass[] = L"AegisAvMainWindow";
constexpr UINT kLogMessage = WM_APP + 10;
constexpr UINT kDoneMessage = WM_APP + 11;
constexpr UINT kStatusMessage = WM_APP + 12;
constexpr int kScanButton = 1001;
constexpr int kWatchButton = 1002;
constexpr int kStopButton = 1003;
constexpr int kQuarantineButton = 1004;
constexpr int kRestoreButton = 1005;

struct AppState {
    HWND window{};
    HWND status{};
    HWND output{};
    HWND scan_button{};
    HWND watch_button{};
    HWND stop_button{};
    HWND quarantine_button{};
    HWND restore_button{};
    HWND restore_hint{};
    HWND quarantine_check{};
    HINSTANCE instance{};
    std::filesystem::path app_directory;
    std::atomic_bool stop_requested{false};
    std::thread worker;
    bool busy{false};
    bool watching{false};
    bool close_when_done{false};
};

std::wstring app_title() {
    return std::wstring(L"AEGIS AV ") + aegis::kVersion;
}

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

std::wstring utf8_to_wide(const std::string& value) {
    if (value.empty()) return {};
    const int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                                           static_cast<int>(value.size()), nullptr, 0);
    if (needed <= 0) return L"[texto inválido]";
    std::wstring output(static_cast<std::size_t>(needed), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                            static_cast<int>(value.size()), output.data(), needed) <= 0) {
        return L"[texto inválido]";
    }
    return output;
}

void append_output(HWND edit, const std::wstring& line) {
    const int length = GetWindowTextLengthW(edit);
    SendMessageW(edit, EM_SETSEL, static_cast<WPARAM>(length), static_cast<LPARAM>(length));
    SendMessageW(edit, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(line.c_str()));
    SendMessageW(edit, EM_SCROLLCARET, 0, 0);
}

void post_log(HWND window, std::wstring line) {
    auto* payload = new (std::nothrow) std::wstring(std::move(line));
    if (!payload) return;
    if (!PostMessageW(window, kLogMessage, 0, reinterpret_cast<LPARAM>(payload))) delete payload;
}

void post_status(HWND window, std::wstring status) {
    auto* payload = new (std::nothrow) std::wstring(std::move(status));
    if (!payload) return;
    if (!PostMessageW(window, kStatusMessage, 0, reinterpret_cast<LPARAM>(payload))) delete payload;
}

void post_done(HWND window) {
    PostMessageW(window, kDoneMessage, 0, 0);
}

// Frees heap payloads of posted messages that are still queued when the window
// is being destroyed. Without this, closing the window while a worker is still
// posting log/status lines leaks every undelivered std::wstring.
void drain_pending_payloads(HWND window) {
    MSG pending{};
    while (PeekMessageW(&pending, window, kLogMessage, kLogMessage, PM_REMOVE)) {
        delete reinterpret_cast<std::wstring*>(pending.lParam);
    }
    while (PeekMessageW(&pending, window, kStatusMessage, kStatusMessage, PM_REMOVE)) {
        delete reinterpret_cast<std::wstring*>(pending.lParam);
    }
}

// Formats one ScanResult as log text. Never touches Win32 controls directly and
// is safe to call from worker threads.
std::wstring format_result(const aegis::ScanResult& item) {
    std::wstring line = L"[" + utf8_to_wide(item.verdict) + L"] " + item.path.wstring() + L"\r\n";
    if (item.verdict == "watch_warning") {
        line = L"[AVISO DO MONITOR] " + item.path.wstring() + L"\r\n    " +
               utf8_to_wide(item.detail) + L"\r\n";
        return line;
    }
    if (!item.detail.empty()) line += L"    " + utf8_to_wide(item.detail) + L"\r\n";
    if (!item.sha256.empty()) line += L"    SHA-256: " + utf8_to_wide(item.sha256) + L"\r\n";
    if (item.quarantined) line += L"    Quarentena: " + item.quarantine_path.wstring() + L"\r\n";
    return line;
}

std::filesystem::path choose_folder(HWND owner) {
    IFileDialog* dialog = nullptr;
    const HRESULT created = CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER,
                                              IID_PPV_ARGS(&dialog));
    if (FAILED(created) || !dialog) return {};

    DWORD flags = 0;
    dialog->GetOptions(&flags);
    dialog->SetOptions(flags | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
    const HRESULT shown = dialog->Show(owner);

    std::filesystem::path selected;
    if (SUCCEEDED(shown)) {
        IShellItem* item = nullptr;
        if (SUCCEEDED(dialog->GetResult(&item)) && item) {
            PWSTR path = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
                selected = path;
                CoTaskMemFree(path);
            }
            item->Release();
        }
    }
    dialog->Release();
    return selected;
}

std::filesystem::path choose_quarantine_file(HWND owner, const std::filesystem::path& quarantine_directory) {
    std::wstring buffer(32768, L'\0');
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = owner;
    dialog.lpstrFilter = L"Arquivos de quarentena AEGIS (*.qtn)\0*.qtn\0Todos os arquivos (*.*)\0*.*\0";
    dialog.nFilterIndex = 1;
    dialog.lpstrFile = buffer.data();
    dialog.nMaxFile = static_cast<DWORD>(buffer.size());
    std::wstring initial_directory;
    std::error_code exists_error;
    if (!quarantine_directory.empty() &&
        std::filesystem::is_directory(quarantine_directory, exists_error)) {
        initial_directory = quarantine_directory.wstring();
        dialog.lpstrInitialDir = initial_directory.c_str();
    }
    dialog.lpstrTitle = L"Selecionar arquivo de quarentena para restaurar";
    dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY | OFN_NOCHANGEDIR;
    if (!GetOpenFileNameW(&dialog)) return {};
    return std::filesystem::path(buffer.c_str());
}

void set_busy_ui(AppState& state, bool busy, bool watching) {
    state.busy = busy;
    state.watching = watching;
    EnableWindow(state.scan_button, !busy);
    EnableWindow(state.watch_button, !busy);
    EnableWindow(state.stop_button, busy);
    EnableWindow(state.quarantine_button, TRUE);
    EnableWindow(state.restore_button, !busy);
    EnableWindow(state.quarantine_check, !busy);
}

void set_all_controls_disabled(AppState& state) {
    EnableWindow(state.scan_button, FALSE);
    EnableWindow(state.watch_button, FALSE);
    EnableWindow(state.stop_button, FALSE);
    EnableWindow(state.quarantine_button, FALSE);
    EnableWindow(state.restore_button, FALSE);
    EnableWindow(state.quarantine_check, FALSE);
}

std::wstring summary_text(const aegis::ScanSummary& summary) {
    return L"Analisados: " + std::to_wstring(summary.scanned) +
           L" | Detecções confirmadas: " + std::to_wstring(summary.detections) +
           L" | Suspeitas (heurística): " + std::to_wstring(summary.suspicious) +
           L" | Ignorados: " + std::to_wstring(summary.skipped) +
           L" | Excluídos: " + std::to_wstring(summary.excluded) +
           L" | Erros: " + std::to_wstring(summary.errors) +
           L" | Quarentena: " + std::to_wstring(summary.quarantined);
}

// Loads config\exclusions.txt when present. Returns false with `error` filled
// on a malformed or unreadable file (never silently ignored).
bool load_default_exclusions(const std::filesystem::path& app_directory,
                             std::vector<std::filesystem::path>& rules,
                             std::wstring& error) {
    rules.clear();
    error.clear();
    const std::filesystem::path file = app_directory / L"config" / L"exclusions.txt";
    std::error_code exists_error;
    if (!std::filesystem::exists(file, exists_error)) return true;
    return aegis::load_exclusions(file, rules, error);
}

void start_restore(AppState& state, const std::filesystem::path& quarantined_file) {
    if (state.busy || quarantined_file.empty()) return;
    if (state.worker.joinable()) state.worker.join();
    state.stop_requested.store(false);
    set_busy_ui(state, true, false);
    SetWindowTextW(state.status, L"Restaurando arquivo da quarentena...");
    append_output(state.output, L"\r\n[AEGIS] Restaurando: " + quarantined_file.wstring() + L"\r\n");

    const HWND window = state.window;
    try {
        state.worker = std::thread([window, quarantined_file] {
            try {
                const aegis::RestoreResult restored = aegis::restore_quarantined_file(quarantined_file);
                if (restored.ok) {
                    post_log(window, L"[RESTAURADO] " + restored.restored_path.wstring() + L"\r\n");
                    if (!restored.error.empty()) {
                        post_log(window, L"[AVISO] " + restored.error + L"\r\n");
                        post_status(window, L"Arquivo restaurado com avisos — veja o registro");
                    } else {
                        post_status(window, L"Arquivo restaurado com integridade verificada");
                    }
                } else {
                    post_log(window, L"[ERRO DE RESTAURAÇÃO] " + restored.error + L"\r\n");
                    post_status(window, L"Falha ao restaurar o arquivo");
                }
            } catch (const std::exception& exception) {
                post_log(window, L"[ERRO INTERNO] Falha inesperada na restauração: " +
                                     utf8_to_wide(exception.what()) + L"\r\n");
                post_status(window, L"Restauração interrompida por erro interno");
            } catch (...) {
                post_log(window, L"[ERRO INTERNO] Falha desconhecida na restauração.\r\n");
                post_status(window, L"Restauração interrompida por erro interno");
            }
            post_done(window);
        });
    } catch (const std::exception& exception) {
        set_busy_ui(state, false, false);
        append_output(state.output, L"[ERRO] Não foi possível iniciar a thread de restauração: " +
                                        utf8_to_wide(exception.what()) + L"\r\n");
        SetWindowTextW(state.status, L"Falha ao iniciar a restauração");
    }
}

void start_scan(AppState& state, const std::filesystem::path& target) {
    if (state.busy || target.empty()) return;
    if (state.worker.joinable()) state.worker.join();
    state.stop_requested.store(false);
    set_busy_ui(state, true, false);
    SetWindowTextW(state.status, (L"Analisando: " + target.wstring()).c_str());
    append_output(state.output, L"\r\n[AEGIS] Iniciando análise: " + target.wstring() + L"\r\n");

    const HWND window = state.window;
    const auto app_dir = state.app_directory;
    const std::atomic_bool* stop = &state.stop_requested;
    const bool quarantine_enabled = SendMessageW(state.quarantine_check, BM_GETCHECK, 0, 0) == BST_CHECKED;

    try {
        state.worker = std::thread([window, app_dir, target, quarantine_enabled, stop] {
            try {
                aegis::HashDatabase database;
                std::wstring error;
                if (!aegis::load_hash_database(app_dir / L"config" / L"threats.sha256", database, error)) {
                    post_log(window, L"[ERRO] Banco de hashes: " + error + L"\r\n");
                    post_status(window, L"Análise não iniciada: erro no banco de hashes");
                    post_done(window);
                    return;
                }

                aegis::ScanOptions options;
                options.target = target;
                options.hash_database = app_dir / L"config" / L"threats.sha256";
                options.quarantine_directory = app_dir / L"quarantine";
                options.quarantine_matches = quarantine_enabled;
                options.cancel = stop;
                std::wstring exclusions_error;
                if (!load_default_exclusions(app_dir, options.excluded_paths, exclusions_error)) {
                    post_log(window, L"[ERRO] Exclusões: " + exclusions_error + L"\r\n");
                    post_status(window, L"Análise não iniciada: erro no arquivo de exclusões");
                    post_done(window);
                    return;
                }

                const aegis::ScanSummary summary = aegis::scan_target(
                    options, database, [window](const aegis::ScanResult& item) {
                        post_log(window, format_result(item));
                    });
                post_log(window, L"\r\n[CONCLUÍDO] " + summary_text(summary) + L"\r\n");
                const bool cancelled = stop->load();
                post_status(window, (cancelled ? L"Análise cancelada — " : L"Análise concluída — ") +
                                        summary_text(summary));
            } catch (const std::exception& exception) {
                post_log(window, L"[ERRO INTERNO] Falha inesperada na análise: " +
                                     utf8_to_wide(exception.what()) + L"\r\n");
                post_status(window, L"Análise interrompida por erro interno");
            } catch (...) {
                post_log(window, L"[ERRO INTERNO] Falha desconhecida na análise.\r\n");
                post_status(window, L"Análise interrompida por erro interno");
            }
            post_done(window);
        });
    } catch (const std::exception& exception) {
        set_busy_ui(state, false, false);
        append_output(state.output, L"[ERRO] Não foi possível iniciar a thread de análise: " +
                                        utf8_to_wide(exception.what()) + L"\r\n");
        SetWindowTextW(state.status, L"Falha ao iniciar a análise");
    }
}

void start_watch(AppState& state, const std::filesystem::path& target) {
    if (state.busy || target.empty()) return;
    if (state.worker.joinable()) state.worker.join();
    state.stop_requested.store(false);
    set_busy_ui(state, true, true);
    SetWindowTextW(state.status, L"Verificando a pasta e iniciando o monitoramento...");
    append_output(state.output, L"\r\n[MONITOR] Observando: " + target.wstring() +
                                 L"\r\nO AEGIS fará uma varredura inicial e depois observará novas alterações.\r\n");

    const HWND window = state.window;
    const auto app_dir = state.app_directory;
    const std::atomic_bool* stop = &state.stop_requested;
    const bool quarantine_enabled = SendMessageW(state.quarantine_check, BM_GETCHECK, 0, 0) == BST_CHECKED;

    try {
        state.worker = std::thread([window, app_dir, target, stop, quarantine_enabled] {
            try {
                aegis::HashDatabase database;
                std::wstring error;
                if (!aegis::load_hash_database(app_dir / L"config" / L"threats.sha256", database, error)) {
                    post_log(window, L"[ERRO] Banco de hashes: " + error + L"\r\n");
                    post_status(window, L"Monitoramento não iniciado: erro no banco de hashes");
                    post_done(window);
                    return;
                }
                aegis::ScanOptions options;
                options.target = target;
                options.hash_database = app_dir / L"config" / L"threats.sha256";
                options.quarantine_directory = app_dir / L"quarantine";
                options.quarantine_matches = quarantine_enabled;
                options.cancel = stop;
                std::wstring exclusions_error;
                if (!load_default_exclusions(app_dir, options.excluded_paths, exclusions_error)) {
                    post_log(window, L"[ERRO] Exclusões: " + exclusions_error + L"\r\n");
                    post_status(window, L"Monitoramento não iniciado: erro no arquivo de exclusões");
                    post_done(window);
                    return;
                }

                const bool ok = aegis::watch_directory(
                    target, options, database, *stop,
                    [window](const aegis::ScanResult& item) {
                        if (item.verdict == "watch_status") {
                            post_status(window,
                                L"Monitoramento ativo — observando alterações na pasta selecionada");
                            post_log(window,
                                L"[MONITOR] Varredura inicial concluída; monitoramento contínuo ativo.\r\n");
                            return;
                        }
                        post_log(window, format_result(item));
                    },
                    error);
                if (!ok) {
                    post_log(window, L"[ERRO DO MONITOR] " + error + L"\r\n");
                    post_status(window, L"Monitoramento não pôde ser iniciado ou foi encerrado por erro");
                } else if (stop->load()) {
                    post_log(window, L"[MONITOR] Monitoramento encerrado pelo usuário.\r\n");
                    post_status(window, L"Monitoramento parado");
                } else {
                    post_log(window, L"[MONITOR] Monitoramento encerrado.\r\n");
                    post_status(window, L"Monitoramento encerrado");
                }
            } catch (const std::exception& exception) {
                post_log(window, L"[ERRO INTERNO] Falha inesperada no monitoramento: " +
                                     utf8_to_wide(exception.what()) + L"\r\n");
                post_status(window, L"Monitoramento interrompido por erro interno");
            } catch (...) {
                post_log(window, L"[ERRO INTERNO] Falha desconhecida no monitoramento.\r\n");
                post_status(window, L"Monitoramento interrompido por erro interno");
            }
            post_done(window);
        });
    } catch (const std::exception& exception) {
        set_busy_ui(state, false, false);
        append_output(state.output, L"[ERRO] Não foi possível iniciar a thread do monitor: " +
                                        utf8_to_wide(exception.what()) + L"\r\n");
        SetWindowTextW(state.status, L"Falha ao iniciar o monitoramento");
    }
}

LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    AppState* state = reinterpret_cast<AppState*>(GetWindowLongPtrW(window, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lparam);
        state = static_cast<AppState*>(create->lpCreateParams);
        state->window = window;
        SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
    }
    if (!state) return DefWindowProcW(window, message, wparam, lparam);

    switch (message) {
    case WM_CREATE: {
        HFONT font = static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
        const std::wstring title = app_title();
        CreateWindowExW(0, L"STATIC", title.c_str(), WS_CHILD | WS_VISIBLE,
                        20, 14, 300, 30, window, nullptr, state->instance, nullptr);
        state->status = CreateWindowExW(0, L"STATIC", L"Pronto — escolha uma pasta para analisar ou monitorar",
                        WS_CHILD | WS_VISIBLE, 20, 48, 840, 24, window, nullptr, state->instance, nullptr);
        state->scan_button = CreateWindowExW(0, L"BUTTON", L"Analisar pasta",
                        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 20, 82, 145, 34, window,
                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kScanButton)), state->instance, nullptr);
        state->watch_button = CreateWindowExW(0, L"BUTTON", L"Monitorar pasta",
                        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 175, 82, 155, 34, window,
                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kWatchButton)), state->instance, nullptr);
        state->stop_button = CreateWindowExW(0, L"BUTTON", L"Parar",
                        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 340, 82, 120, 34, window,
                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kStopButton)), state->instance, nullptr);
        state->quarantine_button = CreateWindowExW(0, L"BUTTON", L"Abrir quarentena",
                        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 470, 82, 145, 34, window,
                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kQuarantineButton)), state->instance, nullptr);
        state->quarantine_check = CreateWindowExW(0, L"BUTTON", L"Quarentena automática (hash exato / YARA)",
                        WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 625, 82, 250, 34, window,
                        nullptr, state->instance, nullptr);
        state->restore_button = CreateWindowExW(0, L"BUTTON", L"Restaurar arquivo...",
                        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 20, 122, 165, 30, window,
                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kRestoreButton)), state->instance, nullptr);
        state->restore_hint = CreateWindowExW(0, L"STATIC",
                        L"Restaura um arquivo .qtn da quarentena para o caminho original, com verificação de integridade.",
                        WS_CHILD | WS_VISIBLE, 195, 129, 650, 22, window, nullptr, state->instance, nullptr);
        state->output = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT",
                        L"Pronto. Escolha uma pasta para analisar ou monitorar.\r\n",
                        WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
                        20, 162, 840, 400, window, nullptr, state->instance, nullptr);
        SendMessageW(state->output, EM_SETLIMITTEXT, 1024 * 1024, 0);
        for (HWND control : {state->status, state->scan_button, state->watch_button,
                             state->stop_button, state->quarantine_button, state->restore_button,
                             state->restore_hint, state->quarantine_check, state->output}) {
            SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        }
        EnableWindow(state->stop_button, FALSE);
        return 0;
    }
    case WM_SIZE: {
        const int width = LOWORD(lparam);
        const int height = HIWORD(lparam);
        if (state->output) {
            MoveWindow(state->output, 20, 162, (std::max)(200, width - 40),
                       (std::max)(100, height - 182), TRUE);
        }
        return 0;
    }
    case WM_COMMAND:
        switch (LOWORD(wparam)) {
        case kScanButton: {
            const auto folder = choose_folder(window);
            if (!folder.empty()) start_scan(*state, folder);
            return 0;
        }
        case kWatchButton: {
            const auto folder = choose_folder(window);
            if (!folder.empty()) start_watch(*state, folder);
            return 0;
        }
        case kStopButton:
            state->stop_requested.store(true);
            SetWindowTextW(state->status, L"Solicitando parada da tarefa atual...");
            EnableWindow(state->stop_button, FALSE);
            return 0;
        case kQuarantineButton: {
            const auto quarantine = state->app_directory / L"quarantine";
            std::error_code ec;
            std::filesystem::create_directories(quarantine, ec);
            if (ec) {
                append_output(state->output, L"[ERRO] Não foi possível criar a pasta de quarentena.\r\n");
            } else {
                ShellExecuteW(window, L"open", quarantine.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            }
            return 0;
        }
        case kRestoreButton: {
            if (state->busy) return 0;
            const auto selected = choose_quarantine_file(window, state->app_directory / L"quarantine");
            if (!selected.empty()) start_restore(*state, selected);
            return 0;
        }
        }
        break;
    case kLogMessage: {
        std::unique_ptr<std::wstring> payload(reinterpret_cast<std::wstring*>(lparam));
        if (payload && state->output) append_output(state->output, *payload);
        return 0;
    }
    case kStatusMessage: {
        std::unique_ptr<std::wstring> payload(reinterpret_cast<std::wstring*>(lparam));
        if (payload && state->status) SetWindowTextW(state->status, payload->c_str());
        return 0;
    }
    case kDoneMessage:
        if (state->worker.joinable()) state->worker.join();
        set_busy_ui(*state, false, false);
        if (state->close_when_done) {
            DestroyWindow(window);
        }
        return 0;
    case WM_CLOSE:
        if (state->worker.joinable()) {
            state->close_when_done = true;
            state->stop_requested.store(true);
            SetWindowTextW(state->status, L"Finalizando a tarefa atual antes de fechar...");
            set_all_controls_disabled(*state);
            return 0;
        }
        DestroyWindow(window);
        return 0;
    case WM_DESTROY:
        if (state->worker.joinable()) {
            state->stop_requested.store(true);
            state->worker.join();
        }
        // The worker has finished, so no further messages will be posted for
        // this window; release any payloads that are still sitting in the queue.
        drain_pending_payloads(window);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

} // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int show_command) {
    const HRESULT com_result = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    AppState state;
    state.instance = instance;
    state.app_directory = executable_directory();

    WNDCLASSEXW window_class{};
    window_class.cbSize = sizeof(window_class);
    window_class.lpfnWndProc = window_proc;
    window_class.hInstance = instance;
    window_class.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    window_class.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    window_class.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    window_class.lpszClassName = kWindowClass;
    if (!RegisterClassExW(&window_class)) {
        if (SUCCEEDED(com_result)) CoUninitialize();
        return 1;
    }

    const std::wstring window_title = app_title() + L" — Segurança do Windows";
    HWND window = CreateWindowExW(0, kWindowClass, window_title.c_str(),
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 900, 640,
        nullptr, nullptr, instance, &state);
    if (!window) {
        if (SUCCEEDED(com_result)) CoUninitialize();
        return 1;
    }
    ShowWindow(window, show_command);
    UpdateWindow(window);

    MSG message{};
    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    if (SUCCEEDED(com_result)) CoUninitialize();
    return static_cast<int>(message.wParam);
}
