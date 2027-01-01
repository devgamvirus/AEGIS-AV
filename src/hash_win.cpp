#include "aegis/hash.hpp"

#include <windows.h>
#include <bcrypt.h>

#include <array>
#include <atomic>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

namespace aegis {
namespace {

class UniqueHandle {
public:
    explicit UniqueHandle(HANDLE handle = INVALID_HANDLE_VALUE) noexcept : handle_(handle) {}
    ~UniqueHandle() { reset(); }
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& other) noexcept : handle_(other.release()) {}
    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) reset(other.release());
        return *this;
    }
    [[nodiscard]] HANDLE get() const noexcept { return handle_; }
    [[nodiscard]] bool valid() const noexcept {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }
    HANDLE release() noexcept {
        HANDLE value = handle_;
        handle_ = INVALID_HANDLE_VALUE;
        return value;
    }
    void reset(HANDLE value = INVALID_HANDLE_VALUE) noexcept {
        if (valid()) CloseHandle(handle_);
        handle_ = value;
    }
private:
    HANDLE handle_;
};

std::wstring win32_error(DWORD code) {
    wchar_t* buffer = nullptr;
    const DWORD length = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
    std::wstring message = length && buffer ? std::wstring(buffer, length) : L"Windows error " + std::to_wstring(code);
    if (buffer) LocalFree(buffer);
    while (!message.empty() && (message.back() == L'\r' || message.back() == L'\n' || message.back() == L' ')) {
        message.pop_back();
    }
    return message;
}

bool same_file_snapshot(const BY_HANDLE_FILE_INFORMATION& a,
                        const BY_HANDLE_FILE_INFORMATION& b) noexcept {
    return a.dwVolumeSerialNumber == b.dwVolumeSerialNumber &&
           a.nFileIndexHigh == b.nFileIndexHigh &&
           a.nFileIndexLow == b.nFileIndexLow &&
           a.nFileSizeHigh == b.nFileSizeHigh &&
           a.nFileSizeLow == b.nFileSizeLow &&
           a.ftLastWriteTime.dwHighDateTime == b.ftLastWriteTime.dwHighDateTime &&
           a.ftLastWriteTime.dwLowDateTime == b.ftLastWriteTime.dwLowDateTime;
}

} // namespace

struct BcryptAlgorithm {
    BCRYPT_ALG_HANDLE handle{nullptr};
    ~BcryptAlgorithm() {
        if (handle) BCryptCloseAlgorithmProvider(handle, 0);
    }
    BcryptAlgorithm(const BcryptAlgorithm&) = delete;
    BcryptAlgorithm& operator=(const BcryptAlgorithm&) = delete;
    BcryptAlgorithm() = default;
};

struct BcryptHash {
    BCRYPT_HASH_HANDLE handle{nullptr};
    ~BcryptHash() {
        if (handle) BCryptDestroyHash(handle);
    }
    BcryptHash(const BcryptHash&) = delete;
    BcryptHash& operator=(const BcryptHash&) = delete;
    BcryptHash() = default;
};

HashResult calculate_sha256(const std::filesystem::path& file,
                            unsigned long long max_bytes,
                            const std::atomic_bool* cancel) {
    HashResult result;
    UniqueHandle input(CreateFileW(file.c_str(), GENERIC_READ,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
                                   nullptr));
    if (!input.valid()) {
        result.error = L"Cannot open file: " + win32_error(GetLastError());
        return result;
    }

    LARGE_INTEGER initial_size{};
    if (!GetFileSizeEx(input.get(), &initial_size) || initial_size.QuadPart < 0) {
        result.error = L"Cannot determine file size: " + win32_error(GetLastError());
        return result;
    }
    if (static_cast<unsigned long long>(initial_size.QuadPart) > max_bytes) {
        result.error = L"File exceeds the configured size limit.";
        return result;
    }

    BY_HANDLE_FILE_INFORMATION before{};
    if (!GetFileInformationByHandle(input.get(), &before)) {
        result.error = L"Cannot read file metadata: " + win32_error(GetLastError());
        return result;
    }

    BcryptAlgorithm algorithm;
    BcryptHash hash;
    std::vector<unsigned char> hash_object;
    std::array<unsigned char, 32> digest{};
    NTSTATUS status = BCryptOpenAlgorithmProvider(&algorithm.handle, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (status < 0) {
        result.error = L"BCryptOpenAlgorithmProvider(SHA-256) failed, NTSTATUS=" + std::to_wstring(status);
        return result;
    }

    DWORD object_size = 0;
    DWORD bytes_returned = 0;
    status = BCryptGetProperty(algorithm.handle, BCRYPT_OBJECT_LENGTH,
                               reinterpret_cast<PUCHAR>(&object_size), sizeof(object_size),
                               &bytes_returned, 0);
    if (status < 0 || object_size == 0 || object_size > 16U * 1024U * 1024U) {
        result.error = L"BCryptGetProperty(BCRYPT_OBJECT_LENGTH) failed, NTSTATUS=" + std::to_wstring(status);
        return result;
    }

    DWORD digest_size = 0;
    status = BCryptGetProperty(algorithm.handle, BCRYPT_HASH_LENGTH,
                               reinterpret_cast<PUCHAR>(&digest_size), sizeof(digest_size),
                               &bytes_returned, 0);
    if (status < 0 || digest_size != digest.size()) {
        result.error = L"CNG provider returned an unexpected SHA-256 digest size; NTSTATUS=" + std::to_wstring(status);
        return result;
    }

    hash_object.resize(object_size);
    status = BCryptCreateHash(algorithm.handle, &hash.handle, hash_object.data(), object_size, nullptr, 0, 0);
    if (status < 0) {
        result.error = L"BCryptCreateHash failed, NTSTATUS=" + std::to_wstring(status);
        return result;
    }

    // Keep the 1 MiB I/O buffer on the heap; large stack allocations caused stack exhaustion.
    std::vector<unsigned char> buffer(1024 * 1024);
    unsigned long long total_read = 0;
    bool read_ok = true;
    for (;;) {
        if (cancel && cancel->load()) {
            result.error = L"Hash cancelled.";
            read_ok = false;
            break;
        }
        DWORD bytes_read = 0;
        if (!ReadFile(input.get(), buffer.data(), static_cast<DWORD>(buffer.size()), &bytes_read, nullptr)) {
            result.error = L"ReadFile failed: " + win32_error(GetLastError());
            read_ok = false;
            break;
        }
        if (bytes_read == 0) break;
        total_read += bytes_read;
        if (total_read > max_bytes) {
            result.error = L"File grew beyond the configured size limit while being scanned.";
            read_ok = false;
            break;
        }
        status = BCryptHashData(hash.handle, buffer.data(), bytes_read, 0);
        if (status < 0) {
            result.error = L"BCryptHashData failed, NTSTATUS=" + std::to_wstring(status);
            read_ok = false;
            break;
        }
    }

    if (read_ok) {
        status = BCryptFinishHash(hash.handle, digest.data(), static_cast<ULONG>(digest.size()), 0);
        if (status < 0) {
            result.error = L"BCryptFinishHash failed, NTSTATUS=" + std::to_wstring(status);
            read_ok = false;
        }
    }

    if (!read_ok) return result;

    BY_HANDLE_FILE_INFORMATION after{};
    if (!GetFileInformationByHandle(input.get(), &after) || !same_file_snapshot(before, after) ||
        total_read != static_cast<unsigned long long>(initial_size.QuadPart)) {
        result.error = L"File changed while being scanned; result discarded. Retry after the file is idle.";
        return result;
    }

    static constexpr char hex[] = "0123456789abcdef";
    result.sha256.reserve(digest.size() * 2);
    for (const unsigned char byte : digest) {
        result.sha256.push_back(hex[(byte >> 4) & 0x0F]);
        result.sha256.push_back(hex[byte & 0x0F]);
    }
    result.ok = true;
    return result;
}

} // namespace aegis
