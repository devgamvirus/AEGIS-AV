#include "aegis/hash.hpp"
#include "aegis/quarantine.hpp"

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
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

namespace {

int g_failures = 0;
int g_checks = 0;

constexpr wchar_t kVaultKeyName[] = L".aegis_vault_key";

void check(bool condition, const std::string& name) {
    ++g_checks;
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

bool write_bytes(const fs::path& path, const std::string& content) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) return false;
    file.write(content.data(), static_cast<std::streamsize>(content.size()));
    file.flush();
    return static_cast<bool>(file);
}

bool read_bytes(const fs::path& path, std::string& content) {
    content.clear();
    std::ifstream file(path, std::ios::binary);
    if (!file) return false;
    std::ostringstream buffer;
    buffer << file.rdbuf();
    if (file.bad()) return false;
    content = buffer.str();
    return true;
}

std::string sha256_of(const fs::path& path) {
    const auto hash = aegis::calculate_sha256(path, (std::numeric_limits<unsigned long long>::max)());
    return hash.ok ? hash.sha256 : std::string();
}

// Counts vault files that are not the persistent DPAPI-protected key file.
// Leftover .tmp / .qtn / .qtn.json files are all counted as payload leftovers.
std::size_t count_vault_payload_files(const fs::path& directory) {
    std::error_code ec;
    if (!fs::exists(directory, ec)) return 0;
    std::size_t count = 0;
    for (fs::directory_iterator it(directory, ec), end; !ec && it != end; it.increment(ec)) {
        if (it->is_regular_file(ec) && it->path().filename() != kVaultKeyName) ++count;
    }
    return count;
}

std::string make_content(std::size_t size, unsigned int seed) {
    std::string content(size, '\0');
    std::uint32_t state = 0x9E3779B9U ^ (seed * 2654435761U);
    for (std::size_t index = 0; index < size; ++index) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        content[index] = static_cast<char>(state & 0xFFU);
    }
    return content;
}

FILETIME make_test_filetime() {
    SYSTEMTIME time{};
    time.wYear = 2024;
    time.wMonth = 6;
    time.wDay = 15;
    time.wHour = 12;
    time.wMinute = 34;
    time.wSecond = 56;
    time.wMilliseconds = 789;
    FILETIME filetime{};
    SystemTimeToFileTime(&time, &filetime);
    return filetime;
}

std::string json_escape_path(const std::wstring& value) {
    std::string output;
    for (const wchar_t ch : value) {
        const char byte = static_cast<char>(ch);
        if (byte == '\\' || byte == '"') output.push_back('\\');
        output.push_back(byte);
    }
    return output;
}

bool create_junction(const fs::path& link, const fs::path& target) {
    const std::wstring command = L"cmd.exe /c mklink /J \"" + link.wstring() + L"\" \"" +
                                 target.wstring() + L"\"";
    std::vector<wchar_t> mutable_command(command.begin(), command.end());
    mutable_command.push_back(L'\0');
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESHOWWINDOW;
    startup.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION process{};
    const BOOL ok = CreateProcessW(nullptr, mutable_command.data(), nullptr, nullptr, FALSE,
                                   CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process);
    if (!ok) return false;
    WaitForSingleObject(process.hProcess, 10000);
    DWORD exit_code = 1;
    GetExitCodeProcess(process.hProcess, &exit_code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    if (exit_code != 0) return false;
    const DWORD attributes = GetFileAttributesW(link.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

struct TempRoot {
    fs::path path;
    explicit TempRoot(const wchar_t* tag) {
        static std::atomic<unsigned int> counter{0};
        path = fs::temp_directory_path() /
            (std::wstring(L"AegisQuarantineTest-") + tag + L"-" +
             std::to_wstring(GetCurrentProcessId()) + L"-" +
             std::to_wstring(Clock::now().time_since_epoch().count()) + L"-" +
             std::to_wstring(counter.fetch_add(1)));
        std::error_code ec;
        fs::create_directories(path, ec);
        if (ec) throw std::runtime_error("cannot create temp directory");
    }
    ~TempRoot() {
        std::error_code ec;
        for (int attempt = 0; attempt < 6; ++attempt) {
            fs::remove_all(path, ec);
            if (!ec) break;
            ec.clear();
            std::this_thread::sleep_for(std::chrono::milliseconds(80));
        }
    }
};

void scenario(const char* name, const std::function<void(const fs::path&)>& body) {
    const int before = g_failures;
    try {
        TempRoot root(L"q");
        body(root.path);
    } catch (const std::exception& exception) {
        ++g_failures;
        std::cerr << "  [FAIL] exception in scenario: " << exception.what() << "\n";
    }
    if (g_failures == before) std::cout << "[PASS] " << name << "\n";
    else std::cerr << "[FAIL] " << name << "\n";
}

// ---------------------------------------------------------------------------

void test_move_and_restore(const fs::path& root) {
    const auto vault = root / L"vault";
    const auto source = root / L"sample.bin";
    const std::string content = make_content(300000, 1);
    check(write_bytes(source, content), "source file created");
    const std::string expected_hash = sha256_of(source);
    check(expected_hash.size() == 64, "source hash computed");

    // Set distinctive timestamps and attributes so restore preservation is testable.
    const FILETIME original_time = make_test_filetime();
    {
        HANDLE handle = CreateFileW(source.c_str(), FILE_WRITE_ATTRIBUTES,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        const BOOL set = handle != INVALID_HANDLE_VALUE &&
                         SetFileTime(handle, &original_time, &original_time, &original_time);
        if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
        check(set != FALSE, "source timestamps set for preservation test");
    }
    const DWORD expected_attributes = FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;
    check(SetFileAttributesW(source.c_str(), expected_attributes) != FALSE,
          "source attributes set for preservation test");
    WIN32_FILE_ATTRIBUTE_DATA original_data{};
    check(GetFileAttributesExW(source.c_str(), GetFileExInfoStandard, &original_data) != FALSE,
          "source attributes recorded before quarantine");

    const auto result = aegis::quarantine_file(source, vault, expected_hash, "SHA-256 database match: Test.Threat");
    check(result.ok, "quarantine succeeds: " + to_utf8(result.error));
    check(!fs::exists(source), "original file was removed after successful quarantine");
    check(result.destination.extension() == L".qtn", "vault file uses .qtn extension");
    check(fs::exists(result.destination), "vault file exists");
    const auto metadata = fs::path(result.destination.wstring() + L".json");
    check(fs::exists(metadata), "metadata sidecar exists");
    check(fs::exists(vault / kVaultKeyName), "DPAPI-protected vault key file exists");

    std::string stored;
    check(read_bytes(result.destination, stored), "vault file is readable");
    check(stored.rfind("AEGISQ2\n", 0) == 0, "vault file starts with the AEGISQ2 encrypted format magic");
    check(stored != content, "stored bytes are not the plaintext");
    const std::size_t expected_vault_size =
        24 + content.size() + (16 - (content.size() % 16)) + 32;
    check(stored.size() == expected_vault_size,
          "vault size equals header + PKCS#7-padded ciphertext + HMAC tag");
    check(sha256_of(result.destination) != expected_hash,
          "stored ciphertext does not hash to the plaintext SHA-256");

    std::string metadata_text;
    check(read_bytes(metadata, metadata_text), "metadata is readable");
    check(metadata_text.find("\"schema\":2") != std::string::npos, "metadata records schema 2");
    check(metadata_text.find(expected_hash) != std::string::npos, "metadata records the SHA-256");
    check(metadata_text.find("SHA-256 database match: Test.Threat") != std::string::npos,
          "metadata records the reason");
    check(metadata_text.find("\"size\":300000") != std::string::npos, "metadata records the size");
    check(metadata_text.find("quarantined_at_utc") != std::string::npos, "metadata records the timestamp");
    check(metadata_text.find("original_path") != std::string::npos, "metadata records the original path");
    check(metadata_text.find("\"encryption\":\"aes-256-cbc-hmac-sha256\"") != std::string::npos,
          "metadata records the encryption algorithm");
    check(metadata_text.find("\"created_time_utc\":") != std::string::npos &&
              metadata_text.find("\"last_write_time_utc\":") != std::string::npos &&
              metadata_text.find("\"last_access_time_utc\":") != std::string::npos &&
              metadata_text.find("\"attributes\":") != std::string::npos,
          "metadata records original timestamps and attributes");
    check(metadata_text.find("\"metadata_mac\":\"") != std::string::npos,
          "metadata carries an authentication tag");

    // Restore through the sidecar path this time.
    const auto restored = aegis::restore_quarantined_file(metadata);
    check(restored.ok, "restore via sidecar succeeds: " + to_utf8(restored.error));
    check(restored.error.empty(), "clean restore reports no warnings");
    check(restored.restored_path == source, "restore returns the original path");
    WIN32_FILE_ATTRIBUTE_DATA restored_data{};
    check(GetFileAttributesExW(source.c_str(), GetFileExInfoStandard, &restored_data) != FALSE,
          "restored attributes are readable");
    check(CompareFileTime(&restored_data.ftCreationTime, &original_data.ftCreationTime) == 0,
          "original creation time was re-applied");
    check(CompareFileTime(&restored_data.ftLastWriteTime, &original_data.ftLastWriteTime) == 0,
          "original last-write time was re-applied");
    check((restored_data.dwFileAttributes & expected_attributes) == expected_attributes &&
              (restored_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0,
          "original hidden and not-content-indexed attributes were re-applied");
    std::string restored_content;
    check(read_bytes(source, restored_content) && restored_content == content,
          "restored file content matches original");
    check(!fs::exists(result.destination), "vault copy removed after verified restore");
    check(!fs::exists(metadata), "metadata sidecar removed after restore");
    check(count_vault_payload_files(vault) == 0, "vault has no leftover payload files");
    check(fs::exists(vault / kVaultKeyName), "vault key remains for future quarantines");
}

void test_encryption_unique_iv(const fs::path& root) {
    const auto vault = root / L"vault";
    const std::string marker = "AEGIS-PLAINTEXT-MARKER-0123456789-";
    std::string content;
    while (content.size() < 80000) content += marker;
    const auto first = root / L"first.bin";
    const auto second = root / L"second.bin";
    check(write_bytes(first, content) && write_bytes(second, content), "two identical files created");
    const std::string hash = sha256_of(first);

    const auto stored_first = aegis::quarantine_file(first, vault, hash, "test");
    const auto stored_second = aegis::quarantine_file(second, vault, hash, "test");
    check(stored_first.ok && stored_second.ok, "both identical files quarantined: " + to_utf8(stored_first.error));
    std::string vault_first;
    std::string vault_second;
    check(read_bytes(stored_first.destination, vault_first) && read_bytes(stored_second.destination, vault_second),
          "both vault files readable");
    check(vault_first.rfind("AEGISQ2\n", 0) == 0 && vault_second.rfind("AEGISQ2\n", 0) == 0,
          "both vault files use the encrypted format");
    check(vault_first.find(marker) == std::string::npos && vault_second.find(marker) == std::string::npos,
          "plaintext marker does not appear in stored files");
    check(vault_first != vault_second,
          "identical files encrypt to different ciphertext (random IV per file)");
    check(vault_first.size() == vault_second.size(), "identical sizes produce identical vault sizes");

    const auto restored_first = aegis::restore_quarantined_file(stored_first.destination);
    const auto restored_second = aegis::restore_quarantined_file(stored_second.destination);
    check(restored_first.ok && restored_second.ok, "both files restored: " + to_utf8(restored_first.error));
    std::string restored_content;
    check(read_bytes(first, restored_content) && restored_content == content,
          "first restored content matches");
    check(read_bytes(second, restored_content) && restored_content == content,
          "second restored content matches");
    check(count_vault_payload_files(vault) == 0, "vault has no leftover payload files");
}

void test_empty_file_roundtrip(const fs::path& root) {
    const auto vault = root / L"vault";
    const auto source = root / L"empty.bin";
    check(write_bytes(source, ""), "empty source file created");
    const std::string empty_hash = sha256_of(source);
    check(empty_hash == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "empty file has the known SHA-256");

    const auto stored = aegis::quarantine_file(source, vault, empty_hash, "empty file test");
    check(stored.ok, "empty file quarantined: " + to_utf8(stored.error));
    check(!fs::exists(source), "empty source removed after quarantine");
    std::string vault_bytes;
    check(read_bytes(stored.destination, vault_bytes), "empty-file vault item readable");
    check(vault_bytes.size() == 24 + 16 + 32 && vault_bytes.rfind("AEGISQ2\n", 0) == 0,
          "empty file vault item is header + one padding block + tag");

    const auto restored = aegis::restore_quarantined_file(stored.destination);
    check(restored.ok, "empty file restored: " + to_utf8(restored.error));
    std::string restored_content = "not empty";
    check(read_bytes(source, restored_content) && restored_content.empty(),
          "restored empty file is zero bytes");
    check(count_vault_payload_files(vault) == 0, "vault has no leftover files after empty-file restore");
}

void test_wrong_hash(const fs::path& root) {
    const auto vault = root / L"vault";
    const auto source = root / L"wrong-hash.bin";
    const std::string content = make_content(20000, 2);
    check(write_bytes(source, content), "source file created");
    const std::string wrong_hash(64, '0');

    const auto result = aegis::quarantine_file(source, vault, wrong_hash, "test");
    check(!result.ok, "quarantine rejects a mismatched SHA-256");
    check(!result.error.empty(), "mismatch produces an error message");
    std::string still_there;
    check(read_bytes(source, still_there) && still_there == content,
          "original file is untouched when the hash does not match");
    check(count_vault_payload_files(vault) == 0, "no partial or finished vault payload files remain after mismatch");

    // Malformed hashes are rejected before touching the file.
    const auto malformed = aegis::quarantine_file(source, vault, "xyz", "test");
    check(!malformed.ok, "malformed SHA-256 is rejected");
    check(fs::exists(source), "source remains after malformed hash rejection");
    const auto short_hash = aegis::quarantine_file(source, vault, "abcd", "test");
    check(!short_hash.ok, "short SHA-256 is rejected");
    check(fs::exists(source), "source remains after short hash rejection");
    check(count_vault_payload_files(vault) == 0, "vault still has no payload files");
}

void test_metadata_failure(const fs::path& root) {
    const auto vault = root / L"vault";
    const auto source = root / L"metadata-failure.bin";
    const std::string content = make_content(50000, 3);
    check(write_bytes(source, content), "source file created");
    const std::string hash = sha256_of(source);

    aegis::QuarantineTestHooks hooks;
    hooks.fail_metadata_write = true;
    const auto result = aegis::quarantine_file_for_test(source, vault, hash, "test", hooks);
    check(!result.ok, "quarantine fails when metadata cannot be written");
    check(fs::exists(source), "original file stays in place when metadata write fails");
    std::string still_there;
    check(read_bytes(source, still_there) && still_there == content, "original content unchanged");
    check(count_vault_payload_files(vault) == 0, "vault copy is rolled back after metadata failure");
}

void test_vault_verify_failure(const fs::path& root) {
    const auto vault = root / L"vault";
    const auto source = root / L"verify-failure.bin";
    check(write_bytes(source, make_content(40000, 4)), "source file created");
    const std::string hash = sha256_of(source);

    aegis::QuarantineTestHooks hooks;
    hooks.fail_vault_verify = true;
    const auto result = aegis::quarantine_file_for_test(source, vault, hash, "test", hooks);
    check(!result.ok, "quarantine fails when stored-copy verification fails");
    check(fs::exists(source), "original file stays in place when vault verification fails");
    check(count_vault_payload_files(vault) == 0, "unverified vault copy is rolled back");
}

void test_recovery_after_failure(const fs::path& root) {
    const auto vault = root / L"vault";
    const auto source = root / L"recover.bin";
    const std::string content = make_content(64000, 5);
    check(write_bytes(source, content), "source file created");
    const std::string hash = sha256_of(source);

    aegis::QuarantineTestHooks hooks;
    hooks.fail_metadata_write = true;
    const auto failed = aegis::quarantine_file_for_test(source, vault, hash, "test", hooks);
    check(!failed.ok, "first attempt fails through the metadata hook");
    check(fs::exists(source), "source file recovered after failure");

    const auto retried = aegis::quarantine_file(source, vault, hash, "test");
    check(retried.ok, "quarantine succeeds on retry: " + to_utf8(retried.error));
    check(!fs::exists(source), "source removed after successful retry");
    check(count_vault_payload_files(vault) == 2, "vault contains exactly the file and its metadata");

    const auto restored = aegis::restore_quarantined_file(retried.destination);
    check(restored.ok, "restore succeeds after recovery: " + to_utf8(restored.error));
    std::string restored_content;
    check(read_bytes(source, restored_content) && restored_content == content, "recovered content is intact");
}

void test_locked_file(const fs::path& root) {
    const auto vault = root / L"vault";
    const auto source = root / L"locked.bin";
    const std::string content = make_content(15000, 6);
    check(write_bytes(source, content), "source file created");
    const std::string hash = sha256_of(source);

    HANDLE lock = CreateFileW(source.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    check(lock != INVALID_HANDLE_VALUE, "exclusive lock acquired");
    if (lock != INVALID_HANDLE_VALUE) {
        const auto while_locked = aegis::quarantine_file(source, vault, hash, "test");
        check(!while_locked.ok, "quarantine fails while the source is locked");
        check(fs::exists(source), "locked source remains in place");
        check(count_vault_payload_files(vault) == 0, "vault stays clean after locked-source failure");
        CloseHandle(lock);
    }

    const auto after_unlock = aegis::quarantine_file(source, vault, hash, "test");
    check(after_unlock.ok, "quarantine succeeds once the lock is released: " + to_utf8(after_unlock.error));
    check(!fs::exists(source), "source removed after unlocked quarantine");
}

void test_invalid_directory(const fs::path& root) {
    const auto source = root / L"invalid-dir.bin";
    check(write_bytes(source, make_content(1000, 7)), "source file created");
    const std::string hash = sha256_of(source);

    const auto not_a_directory = root / L"regular-file.txt";
    check(write_bytes(not_a_directory, "not a directory"), "blocking file created");
    const auto first = aegis::quarantine_file(source, not_a_directory, hash, "test");
    check(!first.ok, "quarantine fails when the vault path is a regular file");
    check(fs::exists(source), "source remains when vault path is invalid");

    const auto directory_source = root / L"directory-source";
    std::error_code ec;
    fs::create_directories(directory_source, ec);
    const auto second = aegis::quarantine_file(directory_source, root / L"vault", hash, "test");
    check(!second.ok, "quarantine rejects a directory as source");
    check(fs::exists(directory_source), "directory source is untouched");

    const auto missing = aegis::quarantine_file(root / L"does-not-exist.bin", root / L"vault", hash, "test");
    check(!missing.ok, "quarantine rejects a missing source");

    const auto empty = aegis::quarantine_file({}, root / L"vault", hash, "test");
    check(!empty.ok, "quarantine rejects an empty source path");
    const auto empty_vault = aegis::quarantine_file(source, {}, hash, "test");
    check(!empty_vault.ok, "quarantine rejects an empty vault path");
    check(fs::exists(source), "source remains after all rejected attempts");
}

void test_reparse_points(const fs::path& root) {
    const auto real_directory = root / L"real-vault";
    std::error_code ec;
    fs::create_directories(real_directory, ec);
    const auto junction = root / L"vault-junction";
    if (create_junction(junction, real_directory)) {
        const auto source = root / L"junction-source.bin";
        check(write_bytes(source, make_content(2000, 8)), "source file created");
        const std::string hash = sha256_of(source);
        const auto result = aegis::quarantine_file(source, junction, hash, "test");
        check(!result.ok, "quarantine rejects a vault directory that is a reparse point");
        check(fs::exists(source), "source remains when the vault is a reparse point");
        check(count_vault_payload_files(real_directory) == 0, "junction target receives no files");
        RemoveDirectoryW(junction.c_str());
    } else {
        std::cout << "  [SKIP] could not create a directory junction on this system\n";
    }

    // A file symlink as the source must be rejected without touching the target.
    const auto target = root / L"symlink-target.txt";
    check(write_bytes(target, "original target content"), "symlink target created");
    const auto symlink_source = root / L"symlink-source.txt";
    if (CreateSymbolicLinkW(symlink_source.c_str(), target.c_str(), 0x2 /* ALLOW_UNPRIVILEGED_CREATE */)) {
        const std::string hash = sha256_of(target);
        const auto result = aegis::quarantine_file(symlink_source, root / L"vault", hash, "test");
        check(!result.ok, "quarantine rejects a symbolic-link source");
        std::string target_content;
        check(read_bytes(target, target_content) && target_content == "original target content",
              "symlink target is untouched");
        check(fs::exists(symlink_source), "symlink itself is untouched");
        check(count_vault_payload_files(root / L"vault") == 0, "vault stays clean after reparse rejection");
        DeleteFileW(symlink_source.c_str());
    } else {
        std::cout << "  [SKIP] file symlink creation not permitted on this system\n";
    }
}

void test_restore_protections(const fs::path& root) {
    const auto vault = root / L"vault";
    const auto source = root / L"protected.bin";
    const std::string content = make_content(12000, 9);
    check(write_bytes(source, content), "source file created");
    const std::string hash = sha256_of(source);
    const auto stored = aegis::quarantine_file(source, vault, hash, "test");
    check(stored.ok, "quarantine succeeds: " + to_utf8(stored.error));
    const auto metadata = fs::path(stored.destination.wstring() + L".json");

    // Existing destination: refuse to overwrite.
    check(write_bytes(source, "new file occupying the original path"), "destination recreated");
    const auto refused = aegis::restore_quarantined_file(stored.destination);
    check(!refused.ok, "restore refuses to overwrite an existing destination");
    std::string occupant;
    check(read_bytes(source, occupant) && occupant == "new file occupying the original path",
          "existing destination is unchanged");
    check(fs::exists(stored.destination) && fs::exists(metadata), "vault copy preserved after refused restore");
    fs::remove(source);

    // Invalid extension.
    const auto bad_name = aegis::restore_quarantined_file(root / L"something.txt");
    check(!bad_name.ok, "restore rejects paths that are not .qtn/.qtn.json");

    // Malformed metadata.
    std::string original_metadata;
    check(read_bytes(metadata, original_metadata) && !original_metadata.empty(), "metadata backed up");
    {
        check(write_bytes(metadata, "{ not valid json"), "metadata corrupted for test");
        const auto broken_restore = aegis::restore_quarantined_file(stored.destination);
        check(!broken_restore.ok, "restore rejects malformed metadata");
        check(!fs::exists(source), "no destination is created for malformed metadata");
        check(write_bytes(metadata, original_metadata), "metadata restored for next check");
    }

    // Tampered vault copy: integrity check must block restore.
    {
        std::string copy;
        check(read_bytes(stored.destination, copy), "vault copy readable");
        if (!copy.empty()) copy[0] = static_cast<char>(copy[0] ^ 0xFF);
        check(write_bytes(stored.destination, copy), "vault copy tampered for test");
        const auto tampered = aegis::restore_quarantined_file(stored.destination);
        check(!tampered.ok, "restore rejects a tampered vault copy");
        check(!fs::exists(source), "tampered copy is not restored to the original path");
        check(fs::exists(stored.destination), "tampered vault copy is kept for inspection");
    }
}

void test_tamper_detection(const fs::path& root) {
    enum class Tamper { Magic, Ciphertext, Tag };
    const wchar_t* names[] = {L"magic", L"ciphertext", L"tag"};
    for (int index = 0; index < 3; ++index) {
        const Tamper kind = static_cast<Tamper>(index);
        const std::wstring label(names[index]);
        const std::string label_utf8 = to_utf8(label);
        const auto vault = root / (L"vault-" + label);
        const auto source = root / (L"tamper-" + label + L".bin");
        const std::string content = make_content(70000, 20U + static_cast<unsigned int>(index));
        check(write_bytes(source, content), "tamper source created (" + label_utf8 + ")");
        const std::string hash = sha256_of(source);
        const auto stored = aegis::quarantine_file(source, vault, hash, "test");
        check(stored.ok, "tamper source quarantined (" + label_utf8 + "): " + to_utf8(stored.error));
        std::string bytes;
        check(read_bytes(stored.destination, bytes) && bytes.size() > 24 + 64 + 32,
              "vault bytes readable (" + label_utf8 + ")");
        if (kind == Tamper::Magic) {
            bytes[0] = static_cast<char>(bytes[0] ^ 0xFF);
        } else if (kind == Tamper::Ciphertext) {
            bytes[24 + 17] = static_cast<char>(bytes[24 + 17] ^ 0x01);
        } else {
            bytes[bytes.size() - 1] = static_cast<char>(bytes[bytes.size() - 1] ^ 0x80);
        }
        check(write_bytes(stored.destination, bytes), "vault bytes tampered (" + label_utf8 + ")");
        const auto restored = aegis::restore_quarantined_file(stored.destination);
        check(!restored.ok && !restored.error.empty(),
              "restore rejects tampered vault (" + label_utf8 + ")");
        check(!fs::exists(source), "tampered vault does not create the destination (" + label_utf8 + ")");
        check(fs::exists(stored.destination), "tampered vault file is kept (" + label_utf8 + ")");
    }
}

void test_missing_key(const fs::path& root) {
    const auto vault = root / L"vault";
    const auto source = root / L"no-key.bin";
    const std::string content = make_content(12000, 25);
    check(write_bytes(source, content), "source file created");
    const std::string hash = sha256_of(source);
    const auto stored = aegis::quarantine_file(source, vault, hash, "test");
    check(stored.ok, "quarantine succeeds before key removal: " + to_utf8(stored.error));
    const auto key_path = vault / kVaultKeyName;
    check(fs::exists(key_path), "vault key exists before removal");
    check(DeleteFileW(key_path.c_str()) != FALSE, "vault key removed for test");

    const auto restored = aegis::restore_quarantined_file(stored.destination);
    check(!restored.ok && !restored.error.empty(), "restore fails when the vault key is missing");
    check(!fs::exists(source), "missing key leaves the original path untouched");
    check(fs::exists(stored.destination), "missing key keeps the vault copy intact");

    // A new quarantine regenerates the key; the new item can be restored.
    const auto second_source = root / L"new-key.bin";
    const std::string second_content = make_content(9000, 26);
    check(write_bytes(second_source, second_content), "second source created");
    const auto second = aegis::quarantine_file(second_source, vault, sha256_of(second_source), "test");
    check(second.ok, "quarantine regenerates the key: " + to_utf8(second.error));
    check(fs::exists(key_path), "vault key recreated");
    const auto second_restore = aegis::restore_quarantined_file(second.destination);
    check(second_restore.ok, "item stored under the regenerated key restores: " + to_utf8(second_restore.error));
    std::string restored_content;
    check(read_bytes(second_source, restored_content) && restored_content == second_content,
          "regenerated-key item content matches");
}

void test_metadata_authentication(const fs::path& root) {
    const auto vault = root / L"vault";
    const auto source = root / L"tamper-meta.bin";
    const auto forged_target = root / L"forged-target.bin";
    const std::string content = make_content(18000, 27);
    check(write_bytes(source, content), "source file created");
    const std::string hash = sha256_of(source);
    const auto stored = aegis::quarantine_file(source, vault, hash, "authenticated metadata test");
    check(stored.ok, "quarantine succeeds: " + to_utf8(stored.error));
    const auto metadata = fs::path(stored.destination.wstring() + L".json");

    std::string original_metadata;
    check(read_bytes(metadata, original_metadata), "metadata readable");
    std::string tampered = original_metadata;
    const std::string original_name = "tamper-meta.bin";
    const std::string forged_name = "forged-target.bin";
    const std::size_t name_position = tampered.find(original_name);
    check(name_position != std::string::npos, "original filename present in metadata");
    tampered.replace(name_position, original_name.size(), forged_name);
    check(write_bytes(metadata, tampered), "metadata original_path tampered for test");

    const auto refused = aegis::restore_quarantined_file(stored.destination);
    check(!refused.ok && !refused.error.empty(),
          "restore rejects metadata whose original_path was modified (HMAC mismatch)");
    check(!fs::exists(forged_target), "tampered metadata cannot redirect the restored file");
    check(!fs::exists(source), "tampered metadata does not restore to the real original path");
    check(fs::exists(stored.destination) && fs::exists(metadata),
          "vault and metadata are kept after metadata authentication failure");

    check(write_bytes(metadata, original_metadata), "original authenticated metadata restored");
    const auto restored = aegis::restore_quarantined_file(stored.destination);
    check(restored.ok, "restore succeeds with untouched authenticated metadata: " + to_utf8(restored.error));
    std::string restored_content;
    check(read_bytes(source, restored_content) && restored_content == content,
          "content restored after metadata authentication test");
}

void test_legacy_plain_schema1(const fs::path& root) {
    const auto vault = root / L"vault-legacy";
    const auto origin = root / L"legacy-origin";
    std::error_code ec;
    fs::create_directories(vault, ec);
    check(!ec, "legacy vault created");
    fs::create_directories(origin, ec);
    check(!ec, "legacy origin created");
    const auto original = origin / L"old-plain.bin";
    const auto vault_file = vault / L"legacy.qtn";
    const std::string content = make_content(5000, 31);
    check(write_bytes(vault_file, content), "legacy plain vault file written");
    const std::string hash = sha256_of(vault_file);

    const std::string metadata_json =
        "{\"schema\":1,\"original_path\":\"" + json_escape_path(original.wstring()) +
        "\",\"sha256\":\"" + hash + "\",\"reason\":\"legacy plain item\",\"size\":5000,"
        "\"quarantined_at_utc\":\"2025-01-01T00:00:00.000Z\"}\n";
    const auto metadata = fs::path(vault_file.wstring() + L".json");
    check(write_bytes(metadata, metadata_json), "legacy schema-1 metadata written");

    const auto restored = aegis::restore_quarantined_file(vault_file);
    check(restored.ok, "legacy schema-1 plain item restores: " + to_utf8(restored.error));
    check(!fs::exists(vault_file) && !fs::exists(metadata), "legacy vault and sidecar removed after restore");
    std::string restored_content;
    check(read_bytes(original, restored_content) && restored_content == content,
          "legacy restored content matches");
    check(!fs::exists(vault / kVaultKeyName), "legacy restore did not require or create a vault key");

    // A tampered legacy plain item is still rejected by SHA-256 verification.
    const auto second_original = origin / L"old-tampered.bin";
    const auto second_vault = vault / L"legacy2.qtn";
    check(write_bytes(second_vault, content), "second legacy vault written");
    const std::string second_hash = sha256_of(second_vault);
    std::string bad_content = content;
    bad_content[0] = static_cast<char>(bad_content[0] ^ 0x55);
    check(write_bytes(second_vault, bad_content), "legacy vault tampered after hashing");
    const std::string second_metadata =
        "{\"schema\":1,\"original_path\":\"" + json_escape_path(second_original.wstring()) +
        "\",\"sha256\":\"" + second_hash + "\",\"reason\":\"legacy\",\"size\":5000}\n";
    check(write_bytes(fs::path(second_vault.wstring() + L".json"), second_metadata),
          "second legacy metadata written");
    const auto refused = aegis::restore_quarantined_file(second_vault);
    check(!refused.ok && !fs::exists(second_original), "legacy tampered plain item is rejected");
}

void test_protected_system_locations(const fs::path& root) {
    wchar_t windows_directory[MAX_PATH + 1]{};
    const UINT length = GetWindowsDirectoryW(windows_directory, MAX_PATH + 1);
    if (length > 0 && length <= MAX_PATH) {
        std::wstring probe = std::wstring(windows_directory) + L"\\win.ini";
        if (GetFileAttributesW(probe.c_str()) != INVALID_FILE_ATTRIBUTES) {
            const auto result = aegis::quarantine_file(probe, root / L"vault", std::string(64, 'a'), "test");
            check(!result.ok, "quarantine refuses files in the Windows directory");
            check(GetFileAttributesW(probe.c_str()) != INVALID_FILE_ATTRIBUTES,
                  "Windows directory file is untouched");
        }
        // Forged metadata pointing at a Windows directory path must not restore there.
        const auto vault = root / L"vault-forged";
        std::error_code ec;
        fs::create_directories(vault, ec);
        const std::string payload = "forged payload";
        const auto vault_file = vault / L"forged.qtn";
        check(write_bytes(vault_file, payload), "forged vault file created");
        const std::string payload_hash = sha256_of(vault_file);
        const std::wstring protected_target = std::wstring(windows_directory) + L"\\aegis-restore-probe.tmp";
        std::string metadata = "{\"schema\":1,\"original_path\":\"";
        for (const wchar_t ch : protected_target) {
            if (ch == L'\\') metadata += "\\\\";
            else metadata.push_back(static_cast<char>(ch));
        }
        metadata += "\",\"sha256\":\"" + payload_hash + "\",\"reason\":\"forged\",\"size\":14}";
        check(write_bytes(fs::path(vault_file.wstring() + L".json"), metadata), "forged metadata written");
        const auto restored = aegis::restore_quarantined_file(vault_file);
        check(!restored.ok, "restore refuses to write into the Windows directory");
        check(GetFileAttributesW(protected_target.c_str()) == INVALID_FILE_ATTRIBUTES,
              "no file was created in the Windows directory");
        check(fs::exists(vault_file), "vault file retained after refused protected-path restore");
    } else {
        std::cout << "  [SKIP] Windows directory unavailable\n";
    }
}

void test_unicode_paths(const fs::path& root) {
    const auto unicode_directory = root / L"pasta ção 日本語";
    std::error_code ec;
    fs::create_directories(unicode_directory, ec);
    check(!ec, "unicode directory created");
    const auto vault = unicode_directory / L"cofre-áé";
    const auto source = unicode_directory / L"arquivo-文件.bin";
    const std::string content = make_content(9000, 10);
    check(write_bytes(source, content), "unicode source created");
    const std::string hash = sha256_of(source);

    const auto stored = aegis::quarantine_file(source, vault, hash, "motivo ção");
    check(stored.ok, "quarantine works with Unicode paths: " + to_utf8(stored.error));
    check(!fs::exists(source), "unicode source removed after quarantine");

    const auto restored = aegis::restore_quarantined_file(stored.destination);
    check(restored.ok, "restore works with Unicode paths: " + to_utf8(restored.error));
    std::string restored_content;
    check(read_bytes(source, restored_content) && restored_content == content,
          "unicode file content is intact after restore");
}

} // namespace

int main() {
    SetConsoleOutputCP(CP_UTF8);
    scenario("move and restore", test_move_and_restore);
    scenario("encryption unique IV", test_encryption_unique_iv);
    scenario("empty file roundtrip", test_empty_file_roundtrip);
    scenario("wrong hash", test_wrong_hash);
    scenario("metadata failure", test_metadata_failure);
    scenario("vault verification failure", test_vault_verify_failure);
    scenario("recovery after failure", test_recovery_after_failure);
    scenario("locked file", test_locked_file);
    scenario("invalid directory", test_invalid_directory);
    scenario("reparse points", test_reparse_points);
    scenario("restore protections", test_restore_protections);
    scenario("tamper detection", test_tamper_detection);
    scenario("missing vault key", test_missing_key);
    scenario("metadata authentication", test_metadata_authentication);
    scenario("legacy schema 1 plain restore", test_legacy_plain_schema1);
    scenario("protected system locations", test_protected_system_locations);
    scenario("unicode paths", test_unicode_paths);

    if (g_failures != 0) {
        std::cerr << g_failures << " of " << g_checks << " quarantine check(s) failed.\n";
        return 1;
    }
    std::cout << "All quarantine tests passed (" << g_checks << " checks).\n";
    return 0;
}
