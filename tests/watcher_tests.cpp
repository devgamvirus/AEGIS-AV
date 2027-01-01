#include "aegis/hash.hpp"
#include "aegis/watcher.hpp"

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <limits>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

namespace {

int g_failures = 0;

void check(bool condition, const std::string& name) {
    if (!condition) {
        ++g_failures;
        std::cerr << "  [FAIL] " << name << "\n";
    }
}

std::string to_utf8(const std::wstring& value) {
    if (value.empty()) return {};
    const int needed = WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
                                           nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return "<?>";
    std::string output(static_cast<std::size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
                        output.data(), needed, nullptr, nullptr);
    return output;
}

struct Record {
    std::wstring filename;
    std::wstring full_path;
    std::string verdict;
    std::string sha256;
    std::string detail;
};

bool write_text_file(const fs::path& path, const std::string& content) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) return false;
    file.write(content.data(), static_cast<std::streamsize>(content.size()));
    file.flush();
    return static_cast<bool>(file);
}

bool append_text_file(const fs::path& path, const std::string& content) {
    std::ofstream file(path, std::ios::binary | std::ios::app);
    if (!file) return false;
    file.write(content.data(), static_cast<std::streamsize>(content.size()));
    file.flush();
    return static_cast<bool>(file);
}

std::string sha256_of_file(const fs::path& path) {
    const auto hash = aegis::calculate_sha256(path, (std::numeric_limits<unsigned long long>::max)());
    return hash.ok ? hash.sha256 : std::string();
}

class Monitor {
public:
    Monitor(const fs::path& root, const fs::path& quarantine = {},
            std::vector<fs::path> excluded_paths = {})
        : root_(root), quarantine_(quarantine) {
        options_.target = root_;
        options_.quarantine_directory = quarantine_;
        options_.excluded_paths = std::move(excluded_paths);
    }

    void set_database(aegis::HashDatabase database) {
        database_ = std::move(database);
    }

    ~Monitor() {
        if (thread_.joinable()) {
            stop_.store(true);
            thread_.join();
        }
    }

    bool start() {
        try {
            thread_ = std::thread([this] { run(); });
            return true;
        } catch (const std::exception& exception) {
            std::cerr << "  cannot start monitor thread: " << exception.what() << "\n";
            return false;
        }
    }

    template <typename Predicate>
    bool wait_until(Predicate predicate, std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lock(mutex_);
        return cv_.wait_for(lock, timeout, [&] { return predicate(records_, finished_); });
    }

    bool wait_for_status(std::chrono::milliseconds timeout = std::chrono::seconds(10)) {
        return wait_until([](const std::vector<Record>& records, bool) {
            return std::any_of(records.begin(), records.end(), [](const Record& record) {
                return record.verdict == "watch_status";
            });
        }, timeout);
    }

    bool wait_for_result(const std::wstring& filename, const std::string& verdict,
                         const std::string& sha256, std::chrono::milliseconds timeout) {
        return wait_until([&](const std::vector<Record>& records, bool) {
            return std::any_of(records.begin(), records.end(), [&](const Record& record) {
                return record.filename == filename && record.verdict == verdict &&
                       (sha256.empty() || record.sha256 == sha256);
            });
        }, timeout);
    }

    bool wait_for_any_verdict(const std::wstring& filename, const std::string& verdict,
                              std::chrono::milliseconds timeout) {
        return wait_for_result(filename, verdict, {}, timeout);
    }

    std::vector<Record> records() {
        std::lock_guard<std::mutex> lock(mutex_);
        return records_;
    }

    std::size_t count_for(const std::wstring& filename) {
        std::lock_guard<std::mutex> lock(mutex_);
        return static_cast<std::size_t>(std::count_if(records_.begin(), records_.end(),
            [&](const Record& record) { return record.filename == filename; }));
    }

    bool finished() {
        std::lock_guard<std::mutex> lock(mutex_);
        return finished_;
    }

    // Requests stop, joins the monitor thread and returns how long shutdown took.
    long long request_stop_and_join() {
        stop_.store(true);
        const auto begin = Clock::now();
        if (thread_.joinable()) thread_.join();
        return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - begin).count();
    }

    bool watch_succeeded() {
        std::lock_guard<std::mutex> lock(mutex_);
        return watch_ok_;
    }

    std::wstring watch_error() {
        std::lock_guard<std::mutex> lock(mutex_);
        return watch_error_;
    }

    // Waits for the monitor to finish by itself within the timeout.
    bool wait_finished(std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lock(mutex_);
        return cv_.wait_for(lock, timeout, [&] { return finished_; });
    }

    // Requests stop, joins, and verifies prompt shutdown and a clean watch result.
    void stop_and_check(const std::string& label, std::chrono::milliseconds max_join = std::chrono::milliseconds(2500)) {
        check(!finished(), label + ": monitor must still be running before stop is requested");
        const long long elapsed = request_stop_and_join();
        check(elapsed <= max_join.count(), label + ": monitor shutdown took " + std::to_string(elapsed) + " ms");
        const std::wstring error = watch_error();
        check(watch_succeeded(), label + ": watch_directory returned success" +
                                 (error.empty() ? std::string() : " (" + to_utf8(error) + ")"));
    }

private:
    void run() {
        const bool ok = aegis::watch_directory(root_, options_, database_, stop_,
            [this](const aegis::ScanResult& result) {
                std::lock_guard<std::mutex> lock(mutex_);
                records_.push_back(Record{result.path.filename().wstring(), result.path.wstring(),
                                          result.verdict, result.sha256, result.detail});
                cv_.notify_all();
            }, watch_error_);
        std::lock_guard<std::mutex> lock(mutex_);
        watch_ok_ = ok;
        finished_ = true;
        cv_.notify_all();
    }

    fs::path root_;
    fs::path quarantine_;
    aegis::ScanOptions options_;
    aegis::HashDatabase database_;
    std::atomic_bool stop_{false};
    std::thread thread_;
    std::mutex mutex_;
    std::condition_variable cv_;
    std::vector<Record> records_;
    bool watch_ok_{false};
    bool finished_{false};
    std::wstring watch_error_;
};

struct TempRoot {
    fs::path path;
    explicit TempRoot(const wchar_t* tag) {
        static std::atomic<unsigned int> counter{0};
        path = fs::temp_directory_path() /
            (std::wstring(L"AegisWatcherTest-") + tag + L"-" +
             std::to_wstring(GetCurrentProcessId()) + L"-" +
             std::to_wstring(Clock::now().time_since_epoch().count()) + L"-" +
             std::to_wstring(counter.fetch_add(1)));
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
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
};

void scenario(const char* name, const std::function<void(const fs::path&)>& body) {
    const int before = g_failures;
    try {
        TempRoot root(L"s");
        body(root.path);
    } catch (const std::exception& exception) {
        ++g_failures;
        std::cerr << "  [FAIL] exception in scenario: " << exception.what() << "\n";
    }
    if (g_failures == before) std::cout << "[PASS] " << name << "\n";
    else std::cerr << "[FAIL] " << name << "\n";
}

// ---------------------------------------------------------------------------

void test_initial_scan_and_new_file(const fs::path& root) {
    check(write_text_file(root / L"seed.txt", "initial watcher test file"), "seed file created");
    Monitor monitor(root);
    check(monitor.start(), "monitor started");
    check(monitor.wait_for_any_verdict(L"seed.txt", "no_detection", std::chrono::seconds(10)),
          "initial scan analyzed seed.txt");
    check(monitor.wait_for_status(), "watch_status emitted after initial scan");

    const auto new_file = root / L"new.txt";
    check(write_text_file(new_file, "new file notification test"), "new file created");
    const std::string new_hash = sha256_of_file(new_file);
    check(!new_hash.empty(), "new file hashed by test");
    check(monitor.wait_for_result(L"new.txt", "no_detection", new_hash, std::chrono::seconds(10)),
          "newly created file was scanned after monitoring started");

    // Unchanged files must not be re-hashed repeatedly by reconciliation.
    std::this_thread::sleep_for(std::chrono::milliseconds(1500));
    check(monitor.count_for(L"seed.txt") == 1, "unchanged seed.txt was not scanned again");
    monitor.stop_and_check("initial+new");
}

void test_modified_file(const fs::path& root) {
    const auto file = root / L"existing.txt";
    check(write_text_file(file, "version-1"), "existing file created");
    Monitor monitor(root);
    check(monitor.start(), "monitor started");
    check(monitor.wait_for_any_verdict(L"existing.txt", "no_detection", std::chrono::seconds(10)),
          "initial version scanned");
    check(monitor.wait_for_status(), "watch_status emitted");

    check(write_text_file(file, "version-2 with different content"), "file modified");
    const std::string modified_hash = sha256_of_file(file);
    check(monitor.wait_for_result(L"existing.txt", "no_detection", modified_hash, std::chrono::seconds(10)),
          "modified file was rescanned with new content hash");
    check(monitor.count_for(L"existing.txt") >= 2, "file scanned at least twice (initial + modification)");
    monitor.stop_and_check("modified");
}

void test_renamed_file(const fs::path& root) {
    const auto original = root / L"original.txt";
    check(write_text_file(original, "rename-me-content"), "original file created");
    Monitor monitor(root);
    check(monitor.start(), "monitor started");
    check(monitor.wait_for_any_verdict(L"original.txt", "no_detection", std::chrono::seconds(10)),
          "original file scanned at start");
    check(monitor.wait_for_status(), "watch_status emitted");

    const auto renamed = root / L"renamed.txt";
    check(MoveFileExW(original.c_str(), renamed.c_str(), 0) != FALSE, "rename original.txt -> renamed.txt");
    const std::string renamed_hash = sha256_of_file(renamed);
    check(monitor.wait_for_result(L"renamed.txt", "no_detection", renamed_hash, std::chrono::seconds(10)),
          "renamed file was scanned under its new name");

    // Create-and-rename quickly: only the final name is expected to be scanned.
    const auto temp_name = root / L"temp-created.txt";
    const auto final_name = root / L"final-renamed.txt";
    check(write_text_file(temp_name, "quick rename payload"), "temp file created");
    check(MoveFileExW(temp_name.c_str(), final_name.c_str(), 0) != FALSE, "quick rename temp -> final");
    const std::string final_hash = sha256_of_file(final_name);
    check(monitor.wait_for_result(L"final-renamed.txt", "no_detection", final_hash, std::chrono::seconds(10)),
          "quickly renamed file was scanned under its final name");
    monitor.stop_and_check("renamed");
}

void test_coalesced_duplicate_events(const fs::path& root) {
    Monitor monitor(root);
    check(monitor.start(), "monitor started");
    check(monitor.wait_for_status(), "watch_status emitted");

    const auto file = root / L"burst.txt";
    std::string full_content;
    {
        std::ofstream out(file, std::ios::binary | std::ios::trunc);
        if (!out) { check(false, "burst file created"); return; }
        const std::string first = "chunk-0;";
        out.write(first.data(), static_cast<std::streamsize>(first.size()));
        out.flush();
        full_content = first;
        for (int index = 1; index < 10; ++index) {
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
            const std::string chunk = "chunk-" + std::to_string(index) + ";";
            out.write(chunk.data(), static_cast<std::streamsize>(chunk.size()));
            out.flush();
            full_content += chunk;
        }
    }
    const std::string final_hash = sha256_of_file(file);
    check(monitor.wait_for_result(L"burst.txt", "no_detection", final_hash, std::chrono::seconds(10)),
          "burst file was scanned with its final content hash");
    std::this_thread::sleep_for(std::chrono::milliseconds(900));
    check(monitor.count_for(L"burst.txt") == 1,
          "rapid duplicate events were coalesced into a single scan (observed " +
          std::to_string(monitor.count_for(L"burst.txt")) + ")");
    monitor.stop_and_check("duplicates");
}

void test_locked_file(const fs::path& root) {
    Monitor monitor(root);
    check(monitor.start(), "monitor started");
    check(monitor.wait_for_status(), "watch_status emitted");

    const auto locked_path = root / L"locked.bin";
    HANDLE handle = CreateFileW(locked_path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    check(handle != INVALID_HANDLE_VALUE, "exclusive file created");
    if (handle == INVALID_HANDLE_VALUE) return;
    const std::string original = "locked content v1";
    DWORD written = 0;
    WriteFile(handle, original.data(), static_cast<DWORD>(original.size()), &written, nullptr);
    check(written == original.size(), "locked file written");

    // While the file is locked without share-read, the monitor retries and must
    // report an error (never a clean no_detection verdict).
    check(monitor.wait_for_any_verdict(L"locked.bin", "scan_error", std::chrono::seconds(15)),
          "locked file produced a scan_error after retries");

    CloseHandle(handle);
    const auto unlocked_time = Clock::now();
    (void)unlocked_time;
    check(append_text_file(locked_path, " + unlocked modification"), "locked file updated after release");
    const std::string updated_hash = sha256_of_file(locked_path);
    check(monitor.wait_until([&](const std::vector<Record>& records, bool) {
        return std::any_of(records.begin(), records.end(), [&](const Record& record) {
            return record.filename == L"locked.bin" && record.verdict == "no_detection" &&
                   record.sha256 == updated_hash;
        });
    }, std::chrono::seconds(10)), "file was scanned successfully after being unlocked");
    monitor.stop_and_check("locked");
}

void test_incomplete_file(const fs::path& root) {
    Monitor monitor(root);
    check(monitor.start(), "monitor started");
    check(monitor.wait_for_status(), "watch_status emitted");

    const auto slow_path = root / L"slow.bin";
    HANDLE handle = CreateFileW(slow_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    check(handle != INVALID_HANDLE_VALUE, "slow file created");
    if (handle == INVALID_HANDLE_VALUE) return;

    std::string full_content;
    for (int chunk_index = 0; chunk_index < 16; ++chunk_index) {
        std::string chunk(2048, static_cast<char>('A' + (chunk_index % 26)));
        chunk[0] = static_cast<char>('0' + (chunk_index % 10));
        DWORD written = 0;
        WriteFile(handle, chunk.data(), static_cast<DWORD>(chunk.size()), &written, nullptr);
        FlushFileBuffers(handle);
        full_content += chunk;
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    CloseHandle(handle);

    const std::string full_hash = sha256_of_file(slow_path);
    check(!full_hash.empty(), "slow file hash computed");
    check(monitor.wait_until([&](const std::vector<Record>& records, bool) {
        return std::any_of(records.begin(), records.end(), [&](const Record& record) {
            return record.filename == L"slow.bin" && record.verdict != "watch_warning" &&
                   record.verdict != "watch_status";
        });
    }, std::chrono::seconds(10)), "slow-written file was scanned eventually");
    const auto records = monitor.records();
    const auto first = std::find_if(records.begin(), records.end(), [](const Record& record) {
        return record.filename == L"slow.bin" && record.verdict != "watch_warning" && record.verdict != "watch_status";
    });
    check(first != records.end() && first->sha256 == full_hash,
          "first scan of the slowly written file saw the complete content (not a partial write)");
    std::this_thread::sleep_for(std::chrono::milliseconds(600));
    check(monitor.count_for(L"slow.bin") == 1, "slow-written file was scanned exactly once");
    monitor.stop_and_check("incomplete");
}

void test_quarantine_directory_excluded(const fs::path& root) {
    const auto quarantine = root / L"quarantine";
    std::error_code ec;
    fs::create_directories(quarantine / L"nested", ec);
    check(!ec, "quarantine directory created");
    check(write_text_file(quarantine / L"old.qtn", "pre-existing quarantined bytes"), "old.qtn created");
    check(write_text_file(quarantine / L"nested" / L"deep.txt", "deep"), "nested quarantine file created");

    Monitor monitor(root, quarantine);
    check(monitor.start(), "monitor started");
    check(monitor.wait_for_status(), "watch_status emitted");

    // Files inside the quarantine subtree must never be reported, not even by
    // the initial scan.
    for (const auto& record : monitor.records()) {
        check(record.filename != L"old.qtn" && record.filename != L"deep.txt",
              "quarantine file was not scanned during initial scan");
    }

    check(write_text_file(root / L"normal.txt", "regular file"), "normal file created");
    check(monitor.wait_for_any_verdict(L"normal.txt", "no_detection", std::chrono::seconds(10)),
          "normal file scanned");
    check(write_text_file(quarantine / L"inside.txt", "new file inside quarantine"), "quarantine file created");
    check(write_text_file(quarantine / L"nested" / L"deep2.txt", "deep2"), "nested quarantine file created");
    check(append_text_file(quarantine / L"old.qtn", " modified"), "old.qtn modified");
    std::this_thread::sleep_for(std::chrono::milliseconds(1600));

    for (const auto& record : monitor.records()) {
        const bool in_quarantine = record.full_path.find(L"quarantine") != std::wstring::npos;
        check(!in_quarantine || record.verdict == "watch_status",
              "quarantine path was excluded from monitoring: " + to_utf8(record.full_path));
    }
    monitor.stop_and_check("quarantine-excluded");
}

void test_path_exclusions_in_monitor(const fs::path& root) {
    const auto skipped_dir = root / L"skip-dir";
    const auto skipped_file = root / L"skip-file.bin";
    std::error_code ec;
    fs::create_directories(skipped_dir, ec);
    check(!ec, "excluded directory created");
    const std::string threat_content = "malicious content shared by excluded and non-excluded files";
    check(write_text_file(skipped_file, threat_content), "excluded file created");
    check(write_text_file(skipped_dir / L"inside.bin", threat_content), "excluded directory child created");
    check(write_text_file(root / L"seed.txt", "seed content"), "seed file created");

    // Compute the hash of the threat content through a temporary probe file and
    // build a SHA-256 database that would classify that content as malicious.
    const auto probe = root / L"content-probe.bin";
    check(write_text_file(probe, threat_content), "probe file created");
    const std::string threat_hash = sha256_of_file(probe);
    check(threat_hash.size() == 64, "threat hash computed");
    fs::remove(probe);
    const auto db_file = root / L"exclusions-db.txt";
    check(write_text_file(db_file, threat_hash + "\tWatcher.ExclusionThreat\n"), "database written");
    aegis::HashDatabase database;
    std::wstring load_error;
    check(database.load(db_file, load_error), "database loaded: " + to_utf8(load_error));

    Monitor monitor(root, {}, {skipped_dir, skipped_file});
    monitor.set_database(std::move(database));
    check(monitor.start(), "monitor started");
    check(monitor.wait_for_status(), "watch_status emitted");

    // Nothing under the excluded paths may be reported by the initial scan.
    for (const auto& record : monitor.records()) {
        check(record.full_path.find(L"skip-file.bin") == std::wstring::npos &&
                  record.full_path.find(L"skip-dir") == std::wstring::npos,
              "excluded path absent from initial scan records: " + to_utf8(record.full_path));
    }

    // Changes inside excluded paths after startup must be ignored, while a new
    // non-excluded file with the same content is detected through the database.
    check(write_text_file(skipped_file, threat_content + " changed"), "excluded file modified");
    check(write_text_file(skipped_dir / L"inside2.bin", threat_content), "new file in excluded dir created");
    check(write_text_file(root / L"real-threat.bin", threat_content), "non-excluded threat file created");
    check(monitor.wait_for_any_verdict(L"real-threat.bin", "malicious", std::chrono::seconds(10)),
          "non-excluded file with the same content is detected");
    std::this_thread::sleep_for(std::chrono::milliseconds(1600));

    std::size_t skipped_records = 0;
    bool real_threat_detected = false;
    for (const auto& record : monitor.records()) {
        if (record.full_path.find(L"skip-file.bin") != std::wstring::npos ||
            record.full_path.find(L"skip-dir") != std::wstring::npos) {
            ++skipped_records;
        }
        if (record.filename == L"real-threat.bin" && record.verdict == "malicious") {
            real_threat_detected = true;
        }
    }
    check(skipped_records == 0, "excluded files and directories never produce monitor records");
    check(real_threat_detected, "monitor reports the malicious verdict for the non-excluded file");
    check(monitor.records().size() >= 2, "monitor returned initial scan and event records");
    monitor.stop_and_check("path-exclusions");
}

void test_unicode_paths(const fs::path& root) {
    Monitor monitor(root);
    check(monitor.start(), "monitor started");
    check(monitor.wait_for_status(), "watch_status emitted");

    const auto unicode_dir = root / L"pasta ção 日本語";
    std::error_code ec;
    fs::create_directories(unicode_dir, ec);
    check(!ec, "unicode directory created");
    const auto unicode_file = unicode_dir / L"arquivo-áé-文件.txt";
    check(write_text_file(unicode_file, "unicode content"), "unicode file created");
    const std::string unicode_hash = sha256_of_file(unicode_file);
    check(monitor.wait_for_result(L"arquivo-áé-文件.txt", "no_detection", unicode_hash, std::chrono::seconds(10)),
          "file with Unicode path was scanned");
    monitor.stop_and_check("unicode");
}

void test_cancellation_during_initial_scan(const fs::path& root) {
    // A large file makes the initial scan take long enough to be cancelled.
    const auto large = root / L"large-initial.bin";
    {
        std::ofstream out(large, std::ios::binary | std::ios::trunc);
        if (!out) { check(false, "large file created"); return; }
        std::string block(1024 * 1024, 'x');
        for (int index = 0; index < 96; ++index) out.write(block.data(), static_cast<std::streamsize>(block.size()));
        out.flush();
        check(static_cast<bool>(out), "large file written");
    }
    Monitor monitor(root);
    check(monitor.start(), "monitor started");
    // Let the initial scan start hashing the large file, then request cancellation.
    std::this_thread::sleep_for(std::chrono::milliseconds(25));
    const long long elapsed = monitor.request_stop_and_join();
    check(elapsed <= 3000, "initial scan cancelled promptly (" + std::to_string(elapsed) + " ms)");
    check(monitor.finished(), "monitor finished after cancellation");
    check(monitor.watch_succeeded(), "watch_directory returned success after cancellation: " +
                                         to_utf8(monitor.watch_error()));
    const auto records = monitor.records();
    const bool saw_status = std::any_of(records.begin(), records.end(), [](const Record& record) {
        return record.verdict == "watch_status";
    });
    check(!saw_status, "no watch_status is emitted after cancellation was requested");
}

void test_shutdown_during_active_monitoring(const fs::path& root) {
    Monitor monitor(root);
    check(monitor.start(), "monitor started");
    check(monitor.wait_for_status(), "watch_status emitted");

    // Generate pending work right before shutdown.
    for (int index = 0; index < 8; ++index) {
        const auto file = root / (L"load-" + std::to_wstring(index) + L".bin");
        std::ofstream out(file, std::ios::binary | std::ios::trunc);
        std::string block(256 * 1024, static_cast<char>('a' + index));
        out.write(block.data(), static_cast<std::streamsize>(block.size()));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(60));
    monitor.stop_and_check("active-monitor", std::chrono::milliseconds(3000));
}

} // namespace

int main() {
    SetConsoleOutputCP(CP_UTF8);
    scenario("initial scan and new file", test_initial_scan_and_new_file);
    scenario("modified file", test_modified_file);
    scenario("renamed file", test_renamed_file);
    scenario("duplicate events coalesced", test_coalesced_duplicate_events);
    scenario("locked file error and recovery", test_locked_file);
    scenario("incomplete file stability", test_incomplete_file);
    scenario("quarantine directory excluded", test_quarantine_directory_excluded);
    scenario("path exclusions in monitor", test_path_exclusions_in_monitor);
    scenario("unicode paths", test_unicode_paths);
    scenario("cancellation during initial scan", test_cancellation_during_initial_scan);
    scenario("shutdown during active monitoring", test_shutdown_during_active_monitoring);

    if (g_failures != 0) {
        std::cerr << g_failures << " watcher check(s) failed.\n";
        return 1;
    }
    std::cout << "All watcher tests passed.\n";
    return 0;
}
