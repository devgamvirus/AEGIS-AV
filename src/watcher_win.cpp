#include "aegis/watcher.hpp"

#include "aegis/exclusions.hpp"

#include "path_util.hpp"

#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <filesystem>
#include <functional>
#include <limits>
#include <mutex>
#include <string>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace aegis {
namespace {

using Clock = std::chrono::steady_clock;

constexpr DWORD kChangeBufferBytes = 64U * 1024U;
// Time to wait after the last notification before considering a file for scanning.
constexpr std::chrono::milliseconds kDebounceWindow{180};
// Time between two identical size/last-write samples required for stability.
constexpr std::chrono::milliseconds kStabilityInterval{140};
constexpr std::chrono::milliseconds kReconcileInterval{1000};
constexpr std::chrono::milliseconds kStopPollInterval{20};
constexpr unsigned kMaxScanAttempts = 5;
constexpr unsigned long long kRetryBaseMs = 150;

class ScopedHandle {
public:
    explicit ScopedHandle(HANDLE value = INVALID_HANDLE_VALUE) noexcept : value_(value) {}
    ~ScopedHandle() { reset(); }
    ScopedHandle(const ScopedHandle&) = delete;
    ScopedHandle& operator=(const ScopedHandle&) = delete;
    ScopedHandle(ScopedHandle&& other) noexcept : value_(other.release()) {}
    ScopedHandle& operator=(ScopedHandle&& other) noexcept {
        if (this != &other) reset(other.release());
        return *this;
    }
    [[nodiscard]] HANDLE get() const noexcept { return value_; }
    [[nodiscard]] bool valid() const noexcept {
        return value_ != nullptr && value_ != INVALID_HANDLE_VALUE;
    }
    HANDLE release() noexcept {
        HANDLE value = value_;
        value_ = INVALID_HANDLE_VALUE;
        return value;
    }
    void reset(HANDLE value = INVALID_HANDLE_VALUE) noexcept {
        if (valid()) CloseHandle(value_);
        value_ = value;
    }
private:
    HANDLE value_;
};

using detail::is_reparse_point;
using detail::is_same_or_child_path;

// Stable map key for a path. Windows paths are compared case-insensitively for ASCII
// letters; the original path spelling is preserved in PendingFile::path.
std::wstring make_path_key(const std::filesystem::path& path) {
    std::error_code absolute_error;
    std::filesystem::path absolute = std::filesystem::absolute(path, absolute_error);
    if (absolute_error) absolute = path;
    std::wstring key = absolute.lexically_normal().wstring();
    for (wchar_t& ch : key) {
        if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch - L'A' + L'a');
    }
    return key;
}

std::wstring widen_ascii(const char* text) {
    std::wstring output;
    if (text == nullptr) return output;
    for (const char* cursor = text; *cursor != '\0'; ++cursor) {
        output.push_back(static_cast<wchar_t>(static_cast<unsigned char>(*cursor)));
    }
    return output;
}

std::string narrow_to_utf8(const std::wstring& value) {
    if (value.empty()) return {};
    if (value.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        return "<message too long to convert>";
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

void invoke_callback(const ScanCallback& callback, const ScanResult& result) noexcept {
    if (!callback) return;
    try {
        callback(result);
    } catch (...) {
        // A misbehaving callback must never terminate a monitor thread.
    }
}

void emit_warning(const std::filesystem::path& path,
                  const std::wstring& message,
                  const ScanCallback& callback) {
    if (!callback) return;
    ScanResult result;
    result.path = path;
    result.verdict = "watch_warning";
    result.detail = narrow_to_utf8(message);
    invoke_callback(callback, result);
}

struct Fingerprint {
    std::uint64_t size{0};
    std::uint64_t write_time{0};

    bool operator==(const Fingerprint& other) const noexcept = default;
};

bool read_fingerprint(const std::filesystem::path& file, Fingerprint& fingerprint) {
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!GetFileAttributesExW(file.c_str(), GetFileExInfoStandard, &data)) return false;
    if ((data.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        return false;
    }
    fingerprint.size = (static_cast<std::uint64_t>(data.nFileSizeHigh) << 32) |
                       static_cast<std::uint64_t>(data.nFileSizeLow);
    fingerprint.write_time = (static_cast<std::uint64_t>(data.ftLastWriteTime.dwHighDateTime) << 32) |
                             static_cast<std::uint64_t>(data.ftLastWriteTime.dwLowDateTime);
    return true;
}

struct SnapshotItem {
    std::filesystem::path path;
    Fingerprint fingerprint;
};

using Snapshot = std::unordered_map<std::wstring, SnapshotItem>;

// Enumerates regular files below root. Excludes reparse points (symlinks/junctions)
// and the quarantine directory subtree. If stop_flag becomes true the enumeration
// aborts and `aborted` is set so the caller can discard the partial snapshot.
Snapshot collect_snapshot(const std::filesystem::path& root,
                          const std::filesystem::path& quarantine_directory,
                          const std::vector<std::filesystem::path>& excluded_paths,
                          const std::atomic_bool* stop_flag,
                          bool& aborted) {
    Snapshot snapshot;
    aborted = false;
    std::error_code iterator_error;
    std::filesystem::recursive_directory_iterator iterator(
        root, std::filesystem::directory_options::skip_permission_denied, iterator_error);
    const std::filesystem::recursive_directory_iterator end;

    while (!iterator_error && iterator != end) {
        if (stop_flag != nullptr && stop_flag->load()) {
            aborted = true;
            return snapshot;
        }
        const std::filesystem::path path = iterator->path();
        const DWORD attributes = GetFileAttributesW(path.c_str());
        if (attributes != INVALID_FILE_ATTRIBUTES) {
            const bool is_directory = (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            const bool is_reparse = (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            const bool in_quarantine = !quarantine_directory.empty() &&
                                       is_same_or_child_path(path, quarantine_directory);
            const bool excluded = is_path_excluded(path, excluded_paths);
            if (in_quarantine || excluded) {
                if (is_directory) iterator.disable_recursion_pending();
            } else if (is_reparse) {
                if (is_directory) iterator.disable_recursion_pending();
            } else if (!is_directory) {
                Fingerprint fingerprint;
                if (read_fingerprint(path, fingerprint)) {
                    std::wstring key = make_path_key(path);
                    if (!key.empty()) {
                        snapshot.insert_or_assign(std::move(key), SnapshotItem{path, fingerprint});
                    }
                }
            }
        }
        iterator.increment(iterator_error);
        if (iterator_error) iterator_error.clear();
    }
    return snapshot;
}

struct PendingFile {
    std::filesystem::path path;
    std::wstring key;
    Clock::time_point last_event{};
    Clock::time_point next_attempt{};
    unsigned int attempts{0};
    bool has_sample{false};
    bool in_progress{false};
    Fingerprint sample{};
    std::uint64_t generation{0};
};

struct SharedState {
    std::mutex mutex;
    std::condition_variable cv;
    std::unordered_map<std::wstring, PendingFile> pending;
    std::unordered_map<std::wstring, Fingerprint> known;
    bool shutting_down{false};
    bool force_reconcile{false};
};

struct WatchContext {
    SharedState state;
    ScanOptions base_options;
    const HashDatabase* database{nullptr};
    const ScanCallback* callback{nullptr};
    const std::atomic_bool* stop_requested{nullptr};
    std::filesystem::path quarantine_directory;
    std::vector<std::filesystem::path> excluded_paths;
    std::atomic_bool cancel_flag{false};
};

bool is_excluded_path(const WatchContext& ctx, const std::filesystem::path& path) {
    if (!ctx.quarantine_directory.empty() && is_same_or_child_path(path, ctx.quarantine_directory)) {
        return true;
    }
    return is_path_excluded(path, ctx.excluded_paths);
}

void enqueue_pending(WatchContext& ctx, const std::filesystem::path& file) {
    if (is_excluded_path(ctx, file)) return;
    std::wstring key = make_path_key(file);
    if (key.empty()) return;
    const Clock::time_point now = Clock::now();
    {
        std::lock_guard<std::mutex> guard(ctx.state.mutex);
        if (ctx.state.shutting_down) return;
        auto [it, inserted] = ctx.state.pending.try_emplace(key);
        PendingFile& entry = it->second;
        if (inserted) {
            entry.path = file;
            entry.key = key;
        }
        entry.last_event = now;
        entry.next_attempt = now;
        entry.attempts = 0;
        entry.has_sample = false;
        entry.generation += 1;
    }
    ctx.state.cv.notify_all();
}

void request_full_reconcile(WatchContext& ctx) {
    {
        std::lock_guard<std::mutex> guard(ctx.state.mutex);
        ctx.state.force_reconcile = true;
    }
    ctx.state.cv.notify_all();
}

ScanSummary scan_guarded(const std::filesystem::path& file,
                         const ScanOptions& options,
                         const HashDatabase& database) noexcept {
    ScanSummary summary;
    try {
        summary = scan_target(options, database, {});
    } catch (const std::exception& exception) {
        ScanResult failure;
        failure.path = file;
        failure.verdict = "scan_error";
        failure.detail = std::string("Unhandled monitor scan exception: ") + exception.what();
        summary.errors = 1;
        summary.results.push_back(std::move(failure));
    } catch (...) {
        ScanResult failure;
        failure.path = file;
        failure.verdict = "scan_error";
        failure.detail = "Unhandled monitor scan exception.";
        summary.errors = 1;
        summary.results.push_back(std::move(failure));
    }
    return summary;
}

void process_job(WatchContext& ctx, const PendingFile& job) {
    SharedState& state = ctx.state;

    Fingerprint fingerprint;
    if (!read_fingerprint(job.path, fingerprint)) {
        // The file vanished or was replaced by a directory/reparse point.
        std::lock_guard<std::mutex> guard(state.mutex);
        const auto pending_it = state.pending.find(job.key);
        if (pending_it != state.pending.end() && pending_it->second.generation == job.generation) {
            state.pending.erase(pending_it);
        }
        state.known.erase(job.key);
        return;
    }

    {
        std::lock_guard<std::mutex> guard(state.mutex);
        const auto known_it = state.known.find(job.key);
        if (known_it != state.known.end() && known_it->second == fingerprint) {
            // Already scanned at this exact size and last-write time.
            const auto pending_it = state.pending.find(job.key);
            if (pending_it != state.pending.end() && pending_it->second.generation == job.generation) {
                state.pending.erase(pending_it);
            }
            return;
        }
    }

    // Stability gate: require two identical observations spaced by kStabilityInterval
    // so files that are still being written are not hashed mid-write.
    if (!job.has_sample || !(job.sample == fingerprint)) {
        std::lock_guard<std::mutex> guard(state.mutex);
        const auto pending_it = state.pending.find(job.key);
        if (pending_it != state.pending.end()) {
            if (pending_it->second.generation == job.generation) {
                pending_it->second.has_sample = true;
                pending_it->second.sample = fingerprint;
                pending_it->second.next_attempt = Clock::now() + kStabilityInterval;
            }
            pending_it->second.in_progress = false;
        }
        return;
    }

    ScanOptions options = ctx.base_options;
    options.target = job.path;
    options.cancel = &ctx.cancel_flag;
    ScanSummary summary = scan_guarded(job.path, options, *ctx.database);

    if (ctx.stop_requested->load() || ctx.cancel_flag.load()) {
        // Shutting down: do not emit late results or touch known state.
        return;
    }

    const bool transient = summary.results.size() == 1 &&
                           summary.results.front().verdict == "scan_error" &&
                           summary.results.front().transient_error;
    if (transient && job.attempts + 1 < kMaxScanAttempts) {
        std::lock_guard<std::mutex> guard(state.mutex);
        const auto pending_it = state.pending.find(job.key);
        if (pending_it != state.pending.end()) {
            if (pending_it->second.generation == job.generation) {
                pending_it->second.attempts = job.attempts + 1;
                const unsigned int shift = (std::min)(pending_it->second.attempts, 3U);
                pending_it->second.next_attempt =
                    Clock::now() + std::chrono::milliseconds(kRetryBaseMs * (1ULL << shift));
            } else {
                pending_it->second.attempts = 0;
                pending_it->second.next_attempt = Clock::now();
            }
            pending_it->second.has_sample = false;
            pending_it->second.in_progress = false;
        }
        return;
    }

    // Final outcome: forward results to the caller and update bookkeeping.
    Fingerprint after;
    const bool have_after = read_fingerprint(job.path, after);
    {
        std::lock_guard<std::mutex> guard(state.mutex);
        if (have_after) state.known[job.key] = after;
        else state.known.erase(job.key);
        const auto pending_it = state.pending.find(job.key);
        if (pending_it != state.pending.end()) {
            if (pending_it->second.generation == job.generation) {
                state.pending.erase(pending_it);
            } else {
                // A newer notification arrived while the scan was running: rescan.
                pending_it->second.in_progress = false;
                pending_it->second.has_sample = false;
                pending_it->second.attempts = 0;
                pending_it->second.next_attempt = Clock::now();
            }
        }
    }

    if (ctx.callback != nullptr) {
        for (const ScanResult& result : summary.results) {
            if (ctx.stop_requested->load()) break;
            invoke_callback(*ctx.callback, result);
        }
    }
}

void worker_main(WatchContext& ctx) {
    SharedState& state = ctx.state;
    for (;;) {
        PendingFile job;
        {
            std::unique_lock<std::mutex> lock(state.mutex);
            for (;;) {
                if (state.shutting_down || ctx.stop_requested->load()) return;
                const Clock::time_point now = Clock::now();
                Clock::time_point earliest = now + std::chrono::hours(1);
                bool found = false;
                for (auto& [key, entry] : state.pending) {
                    (void)key;
                    if (entry.in_progress) continue;
                    const Clock::time_point ready = (std::max)(entry.last_event + kDebounceWindow,
                                                               entry.next_attempt);
                    if (ready <= now) {
                        job = entry;
                        entry.in_progress = true;
                        found = true;
                        break;
                    }
                    if (ready < earliest) earliest = ready;
                }
                if (found) {
                    lock.unlock();
                    break;
                }
                state.cv.wait_until(lock, earliest);
            }
        }
        process_job(ctx, job);
    }
}

void reconciler_main(WatchContext& ctx, const std::filesystem::path& root) {
    SharedState& state = ctx.state;
    for (;;) {
        {
            std::unique_lock<std::mutex> lock(state.mutex);
            state.cv.wait_for(lock, kReconcileInterval, [&ctx, &state] {
                return state.shutting_down || ctx.stop_requested->load() || state.force_reconcile;
            });
            if (ctx.stop_requested->load() || state.shutting_down) return;
            state.force_reconcile = false;
        }

        bool aborted = false;
        Snapshot current = collect_snapshot(root, ctx.quarantine_directory, ctx.excluded_paths,
                                            &ctx.cancel_flag, aborted);
        if (aborted) return;

        const Clock::time_point now = Clock::now();
        bool wake_worker = false;
        {
            std::lock_guard<std::mutex> guard(state.mutex);
            if (state.shutting_down) return;
            for (auto it = state.known.begin(); it != state.known.end();) {
                if (!current.contains(it->first)) it = state.known.erase(it);
                else ++it;
            }
            for (const auto& [key, item] : current) {
                const auto known_it = state.known.find(key);
                if (known_it != state.known.end() && known_it->second == item.fingerprint) continue;
                auto [pending_it, inserted] = state.pending.try_emplace(key);
                PendingFile& entry = pending_it->second;
                if (inserted) {
                    entry.path = item.path;
                    entry.key = key;
                    entry.last_event = now;
                    entry.next_attempt = now;
                    entry.generation = 1;
                    wake_worker = true;
                } else if (!entry.in_progress && entry.next_attempt > now + kDebounceWindow) {
                    // Pending entry is in a long retry backoff; run it soon.
                    entry.last_event = now;
                    entry.next_attempt = now;
                    wake_worker = true;
                }
            }
        }
        if (wake_worker) state.cv.notify_all();
    }
}

void stop_bridge_main(WatchContext& ctx, HANDLE stop_event, std::atomic_bool& bridge_stop) {
    while (!bridge_stop.load()) {
        const bool user_cancel = ctx.base_options.cancel != nullptr && ctx.base_options.cancel->load();
        if (ctx.stop_requested->load() || user_cancel) {
            ctx.cancel_flag.store(true);
            {
                std::lock_guard<std::mutex> guard(ctx.state.mutex);
                ctx.state.shutting_down = true;
            }
            ctx.state.cv.notify_all();
            SetEvent(stop_event);
            return;
        }
        std::this_thread::sleep_for(kStopPollInterval);
    }
}

void cancel_and_drain(HANDLE directory_handle, OVERLAPPED& overlapped) {
    if (directory_handle == INVALID_HANDLE_VALUE || directory_handle == nullptr) return;
    if (!CancelIoEx(directory_handle, &overlapped)) {
        const DWORD cancel_error = GetLastError();
        if (cancel_error == ERROR_NOT_FOUND) {
            // The operation already completed; fall through and reap its result.
        }
    }
    DWORD ignored = 0;
    (void)GetOverlappedResult(directory_handle, &overlapped, &ignored, TRUE);
}

// Arms one asynchronous ReadDirectoryChangesW request.
//
// IMPORTANT: ReadDirectoryChangesW may return TRUE (nonzero) even though the
// overlapped operation is still pending; completion is signalled by the system
// through overlapped.hEvent. Manually calling SetEvent() here made the pump wake
// before completion, after which GetOverlappedResult(..., FALSE) failed with
// ERROR_IO_INCOMPLETE (996) and the monitor exited without scanning new files.
// Never signal the event manually.
bool begin_read(HANDLE directory_handle,
                HANDLE event_handle,
                std::vector<std::byte>& buffer,
                OVERLAPPED& overlapped,
                std::wstring& error,
                bool& overflow) {
    overflow = false;
    ResetEvent(event_handle);
    overlapped = {};
    overlapped.hEvent = event_handle;
    constexpr DWORD filters = FILE_NOTIFY_CHANGE_FILE_NAME |
                              FILE_NOTIFY_CHANGE_LAST_WRITE |
                              FILE_NOTIFY_CHANGE_SIZE |
                              FILE_NOTIFY_CHANGE_CREATION;
    const BOOL started = ReadDirectoryChangesW(
        directory_handle, buffer.data(), static_cast<DWORD>(buffer.size()), TRUE,
        filters, nullptr, &overlapped, nullptr);
    if (!started) {
        const DWORD start_error = GetLastError();
        if (start_error == ERROR_NOTIFY_ENUM_DIR) {
            // The buffer was already overflowing when the request was armed.
            // No read is pending; the caller falls back to reconciliation.
            overflow = true;
            return true;
        }
        if (start_error != ERROR_IO_PENDING) {
            error = L"ReadDirectoryChangesW failed. Windows error: " + std::to_wstring(start_error);
            return false;
        }
    }
    return true;
}

std::vector<std::filesystem::path> collect_changed_files(
    const std::filesystem::path& root,
    const std::vector<std::byte>& buffer,
    DWORD bytes_transferred) {
    std::vector<std::filesystem::path> files;
    std::size_t offset = 0;
    const std::size_t header_size = offsetof(FILE_NOTIFY_INFORMATION, FileName);
    const std::size_t total = (std::min)(static_cast<std::size_t>(bytes_transferred), buffer.size());
    while (offset + header_size <= total) {
        FILE_NOTIFY_INFORMATION info{};
        std::memcpy(&info, buffer.data() + offset, header_size);
        const std::size_t name_bytes = info.FileNameLength;
        if ((name_bytes % sizeof(wchar_t)) != 0 || name_bytes > total - offset - header_size) break;

        if (info.Action == FILE_ACTION_ADDED ||
            info.Action == FILE_ACTION_MODIFIED ||
            info.Action == FILE_ACTION_RENAMED_NEW_NAME) {
            const std::wstring relative_name(
                reinterpret_cast<const wchar_t*>(buffer.data() + offset + header_size),
                name_bytes / sizeof(wchar_t));
            if (!relative_name.empty()) {
                const std::filesystem::path relative(relative_name);
                if (relative.is_relative()) files.push_back(root / relative);
            }
        }

        if (info.NextEntryOffset == 0) break;
        if (info.NextEntryOffset < header_size || info.NextEntryOffset > total - offset) break;
        offset += info.NextEntryOffset;
    }
    return files;
}

struct ThreadGuard {
    std::thread bridge;
    std::thread worker;
    std::thread reconciler;
    std::function<void()> shutdown;

    ~ThreadGuard() {
        if (shutdown) {
            try { shutdown(); } catch (...) {}
        }
        if (reconciler.joinable()) reconciler.join();
        if (worker.joinable()) worker.join();
        if (bridge.joinable()) bridge.join();
    }
};

} // namespace

bool watch_directory(const std::filesystem::path& directory,
                     const ScanOptions& scan_options,
                     const HashDatabase& database,
                     const std::atomic_bool& stop_requested,
                     const ScanCallback& callback,
                     std::wstring& error) {
    error.clear();
    std::error_code fs_error;
    if (directory.empty() || !std::filesystem::is_directory(directory, fs_error) ||
        fs_error || is_reparse_point(directory)) {
        error = L"Watch target must be an accessible directory and cannot be a reparse point.";
        return false;
    }
    if (!scan_options.quarantine_directory.empty() &&
        is_same_or_child_path(directory, scan_options.quarantine_directory)) {
        error = L"Watch target cannot be the quarantine directory or one of its subdirectories.";
        return false;
    }

    ScopedHandle directory_handle(CreateFileW(
        directory.c_str(), FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, nullptr));
    if (!directory_handle.valid()) {
        error = L"Cannot open directory for monitoring. Windows error: " +
                std::to_wstring(GetLastError());
        return false;
    }

    ScopedHandle io_event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    ScopedHandle stop_event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!io_event.valid() || !stop_event.valid()) {
        error = L"Cannot create directory monitor event. Windows error: " +
                std::to_wstring(GetLastError());
        return false;
    }

    WatchContext ctx;
    ctx.base_options = scan_options;
    ctx.database = &database;
    ctx.callback = &callback;
    ctx.stop_requested = &stop_requested;
    ctx.quarantine_directory = scan_options.quarantine_directory;
    ctx.excluded_paths = scan_options.excluded_paths;

    // Snapshot of files that already exist before monitoring starts. Used to skip
    // unchanged files during reconciliation and to recognise rescans.
    {
        bool aborted = false;
        Snapshot initial_snapshot = collect_snapshot(directory, ctx.quarantine_directory,
                                                     ctx.excluded_paths, &stop_requested, aborted);
        if (aborted) return true;
        for (const auto& [key, item] : initial_snapshot) {
            ctx.state.known.emplace(key, item.fingerprint);
        }
    }

    std::array<std::vector<std::byte>, 2> buffers{
        std::vector<std::byte>(kChangeBufferBytes),
        std::vector<std::byte>(kChangeBufferBytes)};
    OVERLAPPED overlapped{};
    std::size_t active_buffer = 0;
    bool read_pending = false;
    std::atomic_bool bridge_stop{false};
    ThreadGuard threads;

    // Arms one notification request in the active buffer. A synchronous
    // buffer-overflow report (ERROR_NOTIFY_ENUM_DIR) does not leave a read
    // pending, so ask the reconciler for a full pass and retry arming.
    auto arm_read = [&]() -> bool {
        for (int attempt = 0; attempt < 4; ++attempt) {
            if (stop_requested.load() || ctx.cancel_flag.load()) return true;
            bool overflow = false;
            if (!begin_read(directory_handle.get(), io_event.get(), buffers[active_buffer],
                            overlapped, error, overflow)) {
                return false;
            }
            if (!overflow) {
                read_pending = true;
                return true;
            }
            read_pending = false;
            request_full_reconcile(ctx);
            emit_warning(directory,
                         L"Directory change buffer overflowed while arming notifications; running a metadata reconciliation pass.",
                         callback);
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        error = L"ReadDirectoryChangesW kept reporting a change-buffer overflow.";
        return false;
    };

    threads.shutdown = [&] {
        ctx.cancel_flag.store(true);
        bridge_stop.store(true);
        {
            std::lock_guard<std::mutex> guard(ctx.state.mutex);
            ctx.state.shutting_down = true;
        }
        ctx.state.cv.notify_all();
        if (stop_event.valid()) SetEvent(stop_event.get());
        if (read_pending) {
            read_pending = false;
            cancel_and_drain(directory_handle.get(), overlapped);
        }
    };

    try {
        threads.bridge = std::thread(stop_bridge_main, std::ref(ctx), stop_event.get(),
                                     std::ref(bridge_stop));
    } catch (const std::exception& exception) {
        error = L"Cannot start monitor stop-bridge thread: " + widen_ascii(exception.what());
        return false;
    }

    // Arm notifications before the initial sweep so changes during that sweep
    // are queued by Windows instead of falling into an unmonitored gap.
    if (!arm_read()) {
        return false;
    }

    ScanOptions initial_options = scan_options;
    initial_options.target = directory;
    initial_options.cancel = &ctx.cancel_flag;
    ScanSummary initial_summary;
    try {
        // Excluded paths are silently ignored by the monitor: the initial scan
        // must not surface "excluded" entries as monitoring results.
        const ScanCallback monitor_callback = [&callback](const ScanResult& result) {
            if (result.verdict == "excluded") return;
            if (callback) callback(result);
        };
        initial_summary = scan_target(initial_options, database, monitor_callback);
    } catch (const std::exception& exception) {
        error = L"Initial scan failed: " + widen_ascii(exception.what());
        return false;
    } catch (...) {
        error = L"Initial scan failed with an unknown exception.";
        return false;
    }

    // Retry files that were temporarily locked or changing during the initial scan.
    for (const ScanResult& result : initial_summary.results) {
        if (result.transient_error && !result.skipped) enqueue_pending(ctx, result.path);
    }

    if (!stop_requested.load() && !ctx.cancel_flag.load()) {
        ScanResult status;
        status.path = directory;
        status.verdict = "watch_status";
        status.detail = "Initial scan complete; directory monitoring is active.";
        invoke_callback(callback, status);
    }

    try {
        threads.worker = std::thread(worker_main, std::ref(ctx));
        threads.reconciler = std::thread(reconciler_main, std::ref(ctx), std::cref(directory));
    } catch (const std::exception& exception) {
        error = L"Cannot start monitor worker thread: " + widen_ascii(exception.what());
        return false;
    }

    bool ok = true;
    while (!stop_requested.load() && !ctx.cancel_flag.load()) {
        HANDLE waits[2] = {stop_event.get(), io_event.get()};
        const DWORD wait_result = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        if (wait_result == WAIT_OBJECT_0) break;
        if (wait_result != WAIT_OBJECT_0 + 1) {
            error = L"Directory monitor wait failed. Windows error: " +
                    std::to_wstring(GetLastError());
            ok = false;
            break;
        }

        DWORD bytes_transferred = 0;
        const BOOL completed = GetOverlappedResult(directory_handle.get(), &overlapped,
                                                   &bytes_transferred, TRUE);
        const DWORD notification_error = completed ? ERROR_SUCCESS : GetLastError();
        read_pending = false;
        if (notification_error == ERROR_OPERATION_ABORTED &&
            (stop_requested.load() || ctx.cancel_flag.load())) {
            break;
        }

        const std::size_t completed_buffer = active_buffer;
        active_buffer = 1 - active_buffer;
        if (!stop_requested.load() && !ctx.cancel_flag.load()) {
            // Re-arm immediately so events arriving while the batch is processed
            // are captured in the other buffer.
            if (!arm_read()) {
                ok = false;
                break;
            }
        }

        if (completed && bytes_transferred > 0) {
            const auto changed_files = collect_changed_files(directory, buffers[completed_buffer],
                                                             bytes_transferred);
            for (const auto& file : changed_files) enqueue_pending(ctx, file);
        } else if (completed || notification_error == ERROR_NOTIFY_ENUM_DIR) {
            // Zero bytes with success, or ERROR_NOTIFY_ENUM_DIR, means the internal
            // change buffer overflowed. Fall back to a reconciliation pass.
            request_full_reconcile(ctx);
            const std::wstring message = completed
                ? L"Directory change buffer overflowed; running a metadata reconciliation pass."
                : L"Directory notifications were lost (ERROR_NOTIFY_ENUM_DIR); running a metadata reconciliation pass.";
            emit_warning(directory, message, callback);
        } else {
            error = L"Cannot retrieve directory notifications. Windows error: " +
                    std::to_wstring(notification_error);
            ok = false;
            break;
        }
    }

    threads.shutdown();
    return ok;
}

} // namespace aegis
