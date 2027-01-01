#include "aegis/quarantine.hpp"

#include "aegis/hash.hpp"
#include "aegis/hash_db.hpp"
#include "path_util.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <dpapi.h>
#include <objbase.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <limits>
#include <string>
#include <vector>

namespace aegis {
namespace {

using detail::is_reparse_point;
using detail::is_same_or_child_path;

constexpr wchar_t kVaultKeyFileName[] = L".aegis_vault_key";
constexpr char kVaultMagic[8] = {'A', 'E', 'G', 'I', 'S', 'Q', '2', '\n'};
constexpr std::size_t kIvSize = 16;
constexpr std::size_t kMacSize = 32;
constexpr std::size_t kAesBlockSize = 16;
constexpr std::size_t kHeaderSize = sizeof(kVaultMagic) + kIvSize;  // 24
constexpr std::size_t kCopyChunk = 256U * 1024U;                    // multiple of 16
constexpr std::size_t kIoChunk = 64U * 1024U;                       // multiple of 16
constexpr char kEncryptionName[] = "aes-256-cbc-hmac-sha256";
constexpr DWORD kSettableAttributes = FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN |
                                      FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE |
                                      FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_TEMPORARY |
                                      FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;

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

struct BcryptAlgorithm {
    BCRYPT_ALG_HANDLE handle{nullptr};
    ~BcryptAlgorithm() { if (handle) BCryptCloseAlgorithmProvider(handle, 0); }
    BcryptAlgorithm(const BcryptAlgorithm&) = delete;
    BcryptAlgorithm& operator=(const BcryptAlgorithm&) = delete;
    BcryptAlgorithm() = default;
};

struct BcryptHash {
    BCRYPT_HASH_HANDLE handle{nullptr};
    ~BcryptHash() { if (handle) BCryptDestroyHash(handle); }
    BcryptHash(const BcryptHash&) = delete;
    BcryptHash& operator=(const BcryptHash&) = delete;
    BcryptHash() = default;
};

std::wstring ntstatus_text(const wchar_t* operation, NTSTATUS status) {
    return std::wstring(operation) + L" failed, NTSTATUS=" + std::to_wstring(status);
}

// Streaming SHA-256 (plain hash, not keyed).
class Sha256Hasher {
public:
    bool init(std::wstring& error) {
        NTSTATUS status = BCryptOpenAlgorithmProvider(&algorithm_.handle, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
        if (status < 0) { error = ntstatus_text(L"BCryptOpenAlgorithmProvider(SHA-256)", status); return false; }
        DWORD object_size = 0;
        DWORD returned = 0;
        status = BCryptGetProperty(algorithm_.handle, BCRYPT_OBJECT_LENGTH,
                                   reinterpret_cast<PUCHAR>(&object_size), sizeof(object_size), &returned, 0);
        if (status < 0 || object_size == 0 || object_size > 16U * 1024U * 1024U) {
            error = ntstatus_text(L"BCryptGetProperty(BCRYPT_OBJECT_LENGTH)", status);
            return false;
        }
        DWORD digest_size = 0;
        status = BCryptGetProperty(algorithm_.handle, BCRYPT_HASH_LENGTH,
                                   reinterpret_cast<PUCHAR>(&digest_size), sizeof(digest_size), &returned, 0);
        if (status < 0 || digest_size != 32) {
            error = ntstatus_text(L"BCryptGetProperty(BCRYPT_HASH_LENGTH)", status);
            return false;
        }
        object_.resize(object_size);
        status = BCryptCreateHash(algorithm_.handle, &hash_.handle, object_.data(), object_size, nullptr, 0, 0);
        if (status < 0) { error = ntstatus_text(L"BCryptCreateHash", status); return false; }
        return true;
    }
    bool update(const unsigned char* data, std::size_t size, std::wstring& error) {
        if (size == 0) return true;
        std::size_t offset = 0;
        while (offset < size) {
            const ULONG chunk = static_cast<ULONG>((std::min)(size - offset,
                                                              static_cast<std::size_t>((std::numeric_limits<ULONG>::max)())));
            const NTSTATUS status = BCryptHashData(hash_.handle,
                                                   const_cast<PUCHAR>(data + offset), chunk, 0);
            if (status < 0) { error = ntstatus_text(L"BCryptHashData", status); return false; }
            offset += chunk;
        }
        return true;
    }
    bool finish(std::array<unsigned char, 32>& digest, std::wstring& error) {
        const NTSTATUS status = BCryptFinishHash(hash_.handle, digest.data(),
                                                 static_cast<ULONG>(digest.size()), 0);
        if (status < 0) { error = ntstatus_text(L"BCryptFinishHash", status); return false; }
        return true;
    }
private:
    BcryptAlgorithm algorithm_;
    BcryptHash hash_;
    std::vector<unsigned char> object_;
};

// Streaming HMAC-SHA256.
class HmacSha256 {
public:
    bool init(const unsigned char* key, std::size_t key_size, std::wstring& error) {
        if (key_size > static_cast<std::size_t>((std::numeric_limits<ULONG>::max)())) {
            error = L"HMAC key is too large.";
            return false;
        }
        NTSTATUS status = BCryptOpenAlgorithmProvider(&algorithm_.handle, BCRYPT_SHA256_ALGORITHM, nullptr,
                                                      BCRYPT_ALG_HANDLE_HMAC_FLAG);
        if (status < 0) { error = ntstatus_text(L"BCryptOpenAlgorithmProvider(HMAC-SHA256)", status); return false; }
        DWORD object_size = 0;
        DWORD returned = 0;
        status = BCryptGetProperty(algorithm_.handle, BCRYPT_OBJECT_LENGTH,
                                   reinterpret_cast<PUCHAR>(&object_size), sizeof(object_size), &returned, 0);
        if (status < 0 || object_size == 0 || object_size > 16U * 1024U * 1024U) {
            error = ntstatus_text(L"BCryptGetProperty(BCRYPT_OBJECT_LENGTH)", status);
            return false;
        }
        DWORD digest_size = 0;
        status = BCryptGetProperty(algorithm_.handle, BCRYPT_HASH_LENGTH,
                                   reinterpret_cast<PUCHAR>(&digest_size), sizeof(digest_size), &returned, 0);
        if (status < 0 || digest_size != 32) {
            error = ntstatus_text(L"BCryptGetProperty(BCRYPT_HASH_LENGTH)", status);
            return false;
        }
        object_.resize(object_size);
        status = BCryptCreateHash(algorithm_.handle, &hash_.handle, object_.data(), object_size,
                                  const_cast<PUCHAR>(key), static_cast<ULONG>(key_size), 0);
        if (status < 0) { error = ntstatus_text(L"BCryptCreateHash(HMAC)", status); return false; }
        return true;
    }
    bool update(const unsigned char* data, std::size_t size, std::wstring& error) {
        if (size == 0) return true;
        std::size_t offset = 0;
        while (offset < size) {
            const ULONG chunk = static_cast<ULONG>((std::min)(size - offset,
                                                              static_cast<std::size_t>((std::numeric_limits<ULONG>::max)())));
            const NTSTATUS status = BCryptHashData(hash_.handle,
                                                   const_cast<PUCHAR>(data + offset), chunk, 0);
            if (status < 0) { error = ntstatus_text(L"BCryptHashData(HMAC)", status); return false; }
            offset += chunk;
        }
        return true;
    }
    bool finish(std::array<unsigned char, 32>& digest, std::wstring& error) {
        const NTSTATUS status = BCryptFinishHash(hash_.handle, digest.data(),
                                                 static_cast<ULONG>(digest.size()), 0);
        if (status < 0) { error = ntstatus_text(L"BCryptFinishHash(HMAC)", status); return false; }
        return true;
    }
private:
    BcryptAlgorithm algorithm_;
    BcryptHash hash_;
    std::vector<unsigned char> object_;
};

// AES-256-CBC without CNG padding (the caller applies PKCS#7 padding). The key
// object keeps the chaining state: the first call passes the IV, subsequent
// calls pass nullptr so CNG continues with the chained IV.
class AesCbc {
public:
    ~AesCbc() { if (key_handle_ != nullptr) BCryptDestroyKey(key_handle_); }
    AesCbc() = default;
    AesCbc(const AesCbc&) = delete;
    AesCbc& operator=(const AesCbc&) = delete;

    bool init(const std::array<unsigned char, 32>& key_bytes, std::wstring& error) {
        NTSTATUS status = BCryptOpenAlgorithmProvider(&algorithm_.handle, BCRYPT_AES_ALGORITHM, nullptr, 0);
        if (status < 0) { error = ntstatus_text(L"BCryptOpenAlgorithmProvider(AES)", status); return false; }
        status = BCryptSetProperty(algorithm_.handle, BCRYPT_CHAINING_MODE,
                                   reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_CBC)),
                                   sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
        if (status < 0) { error = ntstatus_text(L"BCryptSetProperty(BCRYPT_CHAINING_MODE)", status); return false; }
        DWORD object_size = 0;
        DWORD returned = 0;
        status = BCryptGetProperty(algorithm_.handle, BCRYPT_OBJECT_LENGTH,
                                   reinterpret_cast<PUCHAR>(&object_size), sizeof(object_size), &returned, 0);
        if (status < 0 || object_size == 0 || object_size > 16U * 1024U * 1024U) {
            error = ntstatus_text(L"BCryptGetProperty(BCRYPT_OBJECT_LENGTH)", status);
            return false;
        }
        key_object_.resize(object_size);
        status = BCryptGenerateSymmetricKey(algorithm_.handle, &key_handle_, key_object_.data(), object_size,
                                            const_cast<PUCHAR>(key_bytes.data()),
                                            static_cast<ULONG>(key_bytes.size()), 0);
        if (status < 0) { error = ntstatus_text(L"BCryptGenerateSymmetricKey", status); return false; }
        return true;
    }

    bool encrypt(const unsigned char* input, std::size_t length, unsigned char* iv,
                 unsigned char* output, std::size_t output_capacity, std::size_t& written, std::wstring& error) {
        return crypt(false, input, length, iv, output, output_capacity, written, error);
    }
    bool decrypt(const unsigned char* input, std::size_t length, unsigned char* iv,
                 unsigned char* output, std::size_t output_capacity, std::size_t& written, std::wstring& error) {
        return crypt(true, input, length, iv, output, output_capacity, written, error);
    }

private:
    bool crypt(bool decrypting, const unsigned char* input, std::size_t length, unsigned char* iv,
               unsigned char* output, std::size_t output_capacity, std::size_t& written, std::wstring& error) {
        written = 0;
        if (length == 0 || length % kAesBlockSize != 0 || output_capacity < length) {
            error = L"Invalid AES buffer size.";
            return false;
        }
        if (length > static_cast<std::size_t>((std::numeric_limits<ULONG>::max)())) {
            error = L"AES buffer is too large.";
            return false;
        }
        ULONG produced = 0;
        const NTSTATUS status = decrypting
            ? BCryptDecrypt(key_handle_, const_cast<PUCHAR>(input), static_cast<ULONG>(length), nullptr,
                            iv, iv != nullptr ? static_cast<ULONG>(kIvSize) : 0,
                            output, static_cast<ULONG>(output_capacity), &produced, 0)
            : BCryptEncrypt(key_handle_, const_cast<PUCHAR>(input), static_cast<ULONG>(length), nullptr,
                            iv, iv != nullptr ? static_cast<ULONG>(kIvSize) : 0,
                            output, static_cast<ULONG>(output_capacity), &produced, 0);
        if (status < 0) {
            error = ntstatus_text(decrypting ? L"BCryptDecrypt" : L"BCryptEncrypt", status);
            return false;
        }
        if (produced != length) {
            error = L"AES operation produced an unexpected length.";
            return false;
        }
        written = produced;
        return true;
    }

    BcryptAlgorithm algorithm_;
    BCRYPT_KEY_HANDLE key_handle_{nullptr};
    std::vector<unsigned char> key_object_;
};

struct VaultKeys {
    std::array<unsigned char, 32> enc{};
    std::array<unsigned char, 32> mac{};
};

bool hmac_sha256_one_shot(const unsigned char* key, std::size_t key_size,
                          const unsigned char* data, std::size_t data_size,
                          std::array<unsigned char, 32>& out, std::wstring& error) {
    HmacSha256 hmac;
    return hmac.init(key, key_size, error) && hmac.update(data, data_size, error) && hmac.finish(out, error);
}

bool derive_vault_keys(const std::array<unsigned char, 32>& master, VaultKeys& keys, std::wstring& error) {
    static constexpr char kEncLabel[] = "aegis-vault-key-enc-v1";
    static constexpr char kMacLabel[] = "aegis-vault-key-mac-v1";
    return hmac_sha256_one_shot(master.data(), master.size(),
                                reinterpret_cast<const unsigned char*>(kEncLabel), sizeof(kEncLabel) - 1,
                                keys.enc, error) &&
           hmac_sha256_one_shot(master.data(), master.size(),
                                reinterpret_cast<const unsigned char*>(kMacLabel), sizeof(kMacLabel) - 1,
                                keys.mac, error);
}

void vault_dpapi_entropy(DATA_BLOB& blob) {
    static wchar_t entropy[] = L"AEGIS-AV-vault-key-v1";
    blob.pbData = reinterpret_cast<BYTE*>(entropy);
    blob.cbData = static_cast<DWORD>((sizeof(entropy) / sizeof(entropy[0])) * sizeof(wchar_t));
}

bool constant_time_equal(const unsigned char* left, const unsigned char* right, std::size_t size) {
    unsigned char difference = 0;
    for (std::size_t index = 0; index < size; ++index) {
        difference |= static_cast<unsigned char>(left[index] ^ right[index]);
    }
    return difference == 0;
}

// Deletes every armed path on scope exit unless release() was called.
struct CleanupList {
    std::vector<std::filesystem::path> paths;
    void arm(const std::filesystem::path& path) { paths.push_back(path); }
    void release() { paths.clear(); }
    ~CleanupList() {
        for (const auto& path : paths) DeleteFileW(path.c_str());
    }
};

std::string wide_to_utf8(const std::wstring& value) {
    if (value.empty()) return {};
    if (value.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        return "<path-too-long-to-encode>";
    }
    const int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                                           static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return "<path-encoding-failed>";
    std::string output(static_cast<std::size_t>(needed), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                            static_cast<int>(value.size()), output.data(), needed, nullptr, nullptr) <= 0) {
        return "<path-encoding-failed>";
    }
    return output;
}

bool utf8_to_wide(const std::string& value, std::wstring& output) {
    output.clear();
    if (value.empty()) return true;
    if (value.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) return false;
    const int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                                           static_cast<int>(value.size()), nullptr, 0);
    if (needed <= 0) return false;
    output.resize(static_cast<std::size_t>(needed));
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                               static_cast<int>(value.size()), output.data(), needed) > 0;
}

std::string json_escape(const std::string& value) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string output;
    output.reserve(value.size() + 8);
    for (const unsigned char ch : value) {
        switch (ch) {
        case '"': output += "\\\""; break;
        case '\\': output += "\\\\"; break;
        case '\b': output += "\\b"; break;
        case '\f': output += "\\f"; break;
        case '\n': output += "\\n"; break;
        case '\r': output += "\\r"; break;
        case '\t': output += "\\t"; break;
        default:
            if (ch < 0x20) {
                output += "\\u00";
                output.push_back(kHex[(ch >> 4) & 0x0F]);
                output.push_back(kHex[ch & 0x0F]);
            } else {
                output.push_back(static_cast<char>(ch));
            }
        }
    }
    return output;
}

void append_utf8_code_point(std::string& output, unsigned int code_point) {
    if (code_point <= 0x7FU) {
        output.push_back(static_cast<char>(code_point));
    } else if (code_point <= 0x7FFU) {
        output.push_back(static_cast<char>(0xC0U | (code_point >> 6)));
        output.push_back(static_cast<char>(0x80U | (code_point & 0x3FU)));
    } else if (code_point <= 0xFFFFU) {
        output.push_back(static_cast<char>(0xE0U | (code_point >> 12)));
        output.push_back(static_cast<char>(0x80U | ((code_point >> 6) & 0x3FU)));
        output.push_back(static_cast<char>(0x80U | (code_point & 0x3FU)));
    } else {
        output.push_back(static_cast<char>(0xF0U | (code_point >> 18)));
        output.push_back(static_cast<char>(0x80U | ((code_point >> 12) & 0x3FU)));
        output.push_back(static_cast<char>(0x80U | ((code_point >> 6) & 0x3FU)));
        output.push_back(static_cast<char>(0x80U | (code_point & 0x3FU)));
    }
}

bool parse_hex4(const std::string& text, std::size_t offset, unsigned int& value) {
    if (offset + 4 > text.size()) return false;
    value = 0;
    for (std::size_t index = 0; index < 4; ++index) {
        const char ch = text[offset + index];
        value <<= 4;
        if (ch >= '0' && ch <= '9') value |= static_cast<unsigned int>(ch - '0');
        else if (ch >= 'a' && ch <= 'f') value |= static_cast<unsigned int>(ch - 'a' + 10);
        else if (ch >= 'A' && ch <= 'F') value |= static_cast<unsigned int>(ch - 'A' + 10);
        else return false;
    }
    return true;
}

// Minimal JSON string field extractor for the sidecar written by this module.
bool extract_json_string(const std::string& json, const std::string& key, std::string& value) {
    const std::string needle = "\"" + key + "\"";
    std::size_t position = json.find(needle);
    if (position == std::string::npos) return false;
    position = json.find(':', position + needle.size());
    if (position == std::string::npos) return false;
    ++position;
    while (position < json.size() && (json[position] == ' ' || json[position] == '\t')) ++position;
    if (position >= json.size() || json[position] != '"') return false;
    ++position;
    value.clear();
    while (position < json.size()) {
        const unsigned char ch = static_cast<unsigned char>(json[position++]);
        if (ch == '"') return true;
        if (ch != '\\') {
            value.push_back(static_cast<char>(ch));
            continue;
        }
        if (position >= json.size()) return false;
        const char escape = json[position++];
        switch (escape) {
        case '"': value.push_back('"'); break;
        case '\\': value.push_back('\\'); break;
        case '/': value.push_back('/'); break;
        case 'b': value.push_back('\b'); break;
        case 'f': value.push_back('\f'); break;
        case 'n': value.push_back('\n'); break;
        case 'r': value.push_back('\r'); break;
        case 't': value.push_back('\t'); break;
        case 'u': {
            unsigned int code_point = 0;
            if (!parse_hex4(json, position, code_point)) return false;
            position += 4;
            if (code_point >= 0xD800U && code_point <= 0xDBFFU && position + 6 <= json.size() &&
                json[position] == '\\' && json[position + 1] == 'u') {
                unsigned int low = 0;
                if (parse_hex4(json, position + 2, low) && low >= 0xDC00U && low <= 0xDFFFU) {
                    position += 6;
                    code_point = 0x10000U + ((code_point - 0xD800U) << 10) + (low - 0xDC00U);
                }
            }
            append_utf8_code_point(value, code_point);
            break;
        }
        default:
            return false;
        }
    }
    return false;
}

// Minimal unsigned integer field extractor for the sidecar written by this module.
bool extract_json_u64(const std::string& json, const std::string& key, std::uint64_t& value) {
    const std::string needle = "\"" + key + "\"";
    const std::size_t position = json.find(needle);
    if (position == std::string::npos) return false;
    std::size_t cursor = json.find(':', position + needle.size());
    if (cursor == std::string::npos) return false;
    ++cursor;
    while (cursor < json.size() && (json[cursor] == ' ' || json[cursor] == '\t')) ++cursor;
    if (cursor >= json.size() || json[cursor] < '0' || json[cursor] > '9') return false;
    std::uint64_t result = 0;
    while (cursor < json.size() && json[cursor] >= '0' && json[cursor] <= '9') {
        const unsigned int digit = static_cast<unsigned int>(json[cursor] - '0');
        if (result > ((std::numeric_limits<std::uint64_t>::max)() - digit) / 10) return false;
        result = result * 10 + digit;
        ++cursor;
    }
    if (cursor < json.size() && (json[cursor] == '.' || json[cursor] == 'e' || json[cursor] == 'E')) return false;
    value = result;
    return true;
}

std::string lowercase_ascii(std::string value) {
    for (char& ch : value) {
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    }
    return value;
}

std::wstring env_value(const wchar_t* name) {
    const DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
    if (needed == 0) return {};
    std::wstring value(needed, L'\0');
    const DWORD written = GetEnvironmentVariableW(name, value.data(), needed);
    if (written == 0 || written >= needed) return {};
    value.resize(written);
    return value;
}

// Refuses automatic quarantine of files located in core Windows system locations.
bool is_protected_system_path(const std::filesystem::path& source) {
    const std::wstring absolute = detail::normalized_comparison_path(source);
    if (absolute.empty()) return true;
    const std::filesystem::path candidate(absolute);
    const wchar_t* const variables[] = {
        L"SystemRoot", L"windir", L"ProgramFiles", L"ProgramFiles(x86)", L"ProgramData"
    };
    for (const wchar_t* variable : variables) {
        const std::wstring value = env_value(variable);
        if (!value.empty()) {
            const std::filesystem::path protected_directory(value);
            if (is_same_or_child_path(candidate, protected_directory)) return true;
        }
    }
    wchar_t windows_directory[MAX_PATH + 1]{};
    const UINT length = GetWindowsDirectoryW(windows_directory, MAX_PATH + 1);
    if (length > 0 && length <= MAX_PATH) {
        if (is_same_or_child_path(candidate, std::filesystem::path(windows_directory))) return true;
    }
    return false;
}

bool ensure_quarantine_directory(const std::filesystem::path& directory, std::wstring& error) {
    const DWORD existing = GetFileAttributesW(directory.c_str());
    if (existing != INVALID_FILE_ATTRIBUTES) {
        if ((existing & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            error = L"Quarantine path exists but is not a directory: " + directory.wstring();
            return false;
        }
        if ((existing & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            error = L"Quarantine directory cannot be a reparse point: " + directory.wstring();
            return false;
        }
        return true;
    }

    // New quarantine directories get a protected DACL: full control only for
    // SYSTEM, Administrators and the owner. Existing directories keep their ACL.
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    SECURITY_ATTRIBUTES attributes{};
    LPSECURITY_ATTRIBUTES attributes_ptr = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)",
            SDDL_REVISION_1, &descriptor, nullptr)) {
        attributes.nLength = sizeof(attributes);
        attributes.lpSecurityDescriptor = descriptor;
        attributes.bInheritHandle = FALSE;
        attributes_ptr = &attributes;
    }
    const BOOL created = CreateDirectoryW(directory.c_str(), attributes_ptr);
    const DWORD create_error = created ? ERROR_SUCCESS : GetLastError();
    if (descriptor != nullptr) LocalFree(descriptor);
    if (!created && create_error != ERROR_ALREADY_EXISTS) {
        std::error_code ec;
        std::filesystem::create_directories(directory, ec);
        if (ec) {
            error = L"Cannot create quarantine directory (Windows error " +
                    std::to_wstring(create_error) + L"): " + directory.wstring();
            return false;
        }
    }
    const DWORD after = GetFileAttributesW(directory.c_str());
    if (after == INVALID_FILE_ATTRIBUTES || (after & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        error = L"Quarantine directory could not be created: " + directory.wstring();
        return false;
    }
    if ((after & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        error = L"Quarantine directory resolved to a reparse point: " + directory.wstring();
        return false;
    }
    return true;
}

bool write_all(HANDLE handle, const unsigned char* data, std::size_t size) noexcept {
    std::size_t offset = 0;
    while (offset < size) {
        const std::size_t remaining = size - offset;
        const DWORD chunk = static_cast<DWORD>((std::min)(remaining, static_cast<std::size_t>(64U * 1024U)));
        DWORD written = 0;
        if (!WriteFile(handle, data + offset, chunk, &written, nullptr) || written == 0) return false;
        offset += written;
    }
    return true;
}

bool read_exact(HANDLE handle, unsigned char* data, std::size_t size) noexcept {
    std::size_t offset = 0;
    while (offset < size) {
        const DWORD want = static_cast<DWORD>((std::min)(size - offset, static_cast<std::size_t>(64U * 1024U)));
        DWORD got = 0;
        if (!ReadFile(handle, data + offset, want, &got, nullptr) || got == 0) return false;
        offset += got;
    }
    return true;
}

bool read_small_file(const std::filesystem::path& file, std::size_t max_bytes, std::string& output) {
    output.clear();
    ScopedHandle handle(CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!handle.valid()) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(handle.get(), &info)) return false;
    if ((info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) return false;
    const std::uint64_t size = (static_cast<std::uint64_t>(info.nFileSizeHigh) << 32) |
                               static_cast<std::uint64_t>(info.nFileSizeLow);
    if (size > max_bytes) return false;
    output.resize(static_cast<std::size_t>(size));
    if (!output.empty() && !read_exact(handle.get(), reinterpret_cast<unsigned char*>(output.data()), output.size())) {
        output.clear();
        return false;
    }
    return true;
}

std::string current_utc_timestamp() {
    SYSTEMTIME time{};
    GetSystemTime(&time);
    char buffer[40]{};
    const int written = std::snprintf(buffer, sizeof(buffer),
        "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
        static_cast<unsigned int>(time.wYear), static_cast<unsigned int>(time.wMonth),
        static_cast<unsigned int>(time.wDay), static_cast<unsigned int>(time.wHour),
        static_cast<unsigned int>(time.wMinute), static_cast<unsigned int>(time.wSecond),
        static_cast<unsigned int>(time.wMilliseconds));
    if (written <= 0 || written >= static_cast<int>(sizeof(buffer))) return "1970-01-01T00:00:00.000Z";
    return std::string(buffer, static_cast<std::size_t>(written));
}

std::string hex_digest(const std::array<unsigned char, 32>& digest) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string output;
    output.reserve(digest.size() * 2);
    for (const unsigned char byte : digest) {
        output.push_back(kHex[(byte >> 4) & 0x0F]);
        output.push_back(kHex[byte & 0x0F]);
    }
    return output;
}

std::uint64_t filetime_to_u64(const FILETIME& time) {
    return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32) |
           static_cast<std::uint64_t>(time.dwLowDateTime);
}

FILETIME u64_to_filetime(std::uint64_t value) {
    FILETIME time{};
    time.dwLowDateTime = static_cast<DWORD>(value & 0xFFFFFFFFULL);
    time.dwHighDateTime = static_cast<DWORD>(value >> 32);
    return time;
}

// ---------------------------------------------------------------------------
// Vault key management (DPAPI CurrentUser + per-vault random master key)
// ---------------------------------------------------------------------------

bool load_or_create_vault_key(const std::filesystem::path& vault_directory,
                              bool create_if_missing,
                              VaultKeys& keys,
                              std::wstring& error,
                              VaultKeyScope key_scope = VaultKeyScope::CurrentUser) {
    const std::filesystem::path key_path = vault_directory / kVaultKeyFileName;
    std::string protected_blob;

    const DWORD existing = GetFileAttributesW(key_path.c_str());
    if (existing == INVALID_FILE_ATTRIBUTES) {
        if (!create_if_missing) {
            error = L"Vault key file is missing; the encrypted quarantine cannot be opened: " + key_path.wstring();
            return false;
        }
        std::array<unsigned char, 32> master{};
        if (BCryptGenRandom(nullptr, master.data(), static_cast<ULONG>(master.size()),
                            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
            error = L"BCryptGenRandom failed while creating the vault key.";
            return false;
        }
        DATA_BLOB in{};
        in.pbData = master.data();
        in.cbData = static_cast<DWORD>(master.size());
        DATA_BLOB entropy{};
        vault_dpapi_entropy(entropy);
        DATA_BLOB encrypted_key{};
        if (!CryptProtectData(&in, L"AEGIS AV vault key", &entropy, nullptr, nullptr,
                              CRYPTPROTECT_UI_FORBIDDEN, &encrypted_key)) {
            SecureZeroMemory(master.data(), master.size());
            error = L"CryptProtectData failed while protecting the vault key (Windows error " +
                    std::to_wstring(GetLastError()) + L").";
            return false;
        }
        // Key file format: "AEGISKEY2\n" + scope byte ('U' = CurrentUser, 'M' = LocalMachine) + DPAPI blob
        constexpr char kKeyFileMagic[] = "AEGISKEY2\n";
        const char scope_byte = (key_scope == VaultKeyScope::LocalMachine) ? 'M' : 'U';
        const std::filesystem::path temp_key = vault_directory /
            (std::wstring(L".aegis_vault_key.tmp-") + std::to_wstring(GetCurrentProcessId()) + L"-" +
             std::to_wstring(GetTickCount64()));
        bool stored = false;
        {
            ScopedHandle handle(CreateFileW(temp_key.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                            FILE_ATTRIBUTE_NORMAL, nullptr));
            if (handle.valid()) {
                stored = write_all(handle.get(),
                                   reinterpret_cast<const unsigned char*>(kKeyFileMagic),
                                   sizeof(kKeyFileMagic) - 1) &&
                         write_all(handle.get(),
                                   reinterpret_cast<const unsigned char*>(&scope_byte), 1) &&
                         write_all(handle.get(), encrypted_key.pbData, encrypted_key.cbData) &&
                         FlushFileBuffers(handle.get());
            }
        }
        if (encrypted_key.pbData != nullptr) {
            SecureZeroMemory(encrypted_key.pbData, encrypted_key.cbData);
            LocalFree(encrypted_key.pbData);
        }
        if (!stored) {
            DeleteFileW(temp_key.c_str());
            SecureZeroMemory(master.data(), master.size());
            error = L"Cannot create the vault key file: " + key_path.wstring();
            return false;
        }
        // Another process may have created the key between the attribute check
        // and our move. Prefer the existing key in that case.
        if (!MoveFileExW(temp_key.c_str(), key_path.c_str(), MOVEFILE_WRITE_THROUGH)) {
            DeleteFileW(temp_key.c_str());
            if (GetFileAttributesW(key_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
                SecureZeroMemory(master.data(), master.size());
                error = L"Cannot finalize the vault key file: " + key_path.wstring();
                return false;
            }
            protected_blob.clear();
        } else {
            const bool derived = derive_vault_keys(master, keys, error);
            SecureZeroMemory(master.data(), master.size());
            return derived;
        }
    } else {
        if ((existing & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
            error = L"Vault key path is not a regular file: " + key_path.wstring();
            return false;
        }
        std::string key_file_content;
        if (!read_small_file(key_path, 4096, key_file_content) || key_file_content.empty()) {
            error = L"Cannot read the vault key file: " + key_path.wstring();
            return false;
        }
        constexpr char kKeyFileMagic[] = "AEGISKEY2\n";
        const std::size_t magic_len = sizeof(kKeyFileMagic) - 1;
        // Check for new format with magic header and scope byte
        if (key_file_content.size() >= magic_len + 1 &&
            std::memcmp(key_file_content.data(), kKeyFileMagic, magic_len) == 0) {
            // New format: magic + scope byte + DPAPI blob
            // scope byte: 'U' = CurrentUser, 'M' = LocalMachine
            // We read the scope byte but the key file was already created with the correct scope;
            // we just skip it to get to the DPAPI blob.
            protected_blob = key_file_content.substr(magic_len + 1);
        } else {
            // Legacy format: raw DPAPI blob (assume CurrentUser)
            protected_blob = std::move(key_file_content);
        }
        if (protected_blob.empty()) {
            error = L"Vault key file is empty or malformed: " + key_path.wstring();
            return false;
        }
    }

    DATA_BLOB in{};
    in.pbData = reinterpret_cast<BYTE*>(protected_blob.data());
    in.cbData = static_cast<DWORD>(protected_blob.size());
    DATA_BLOB entropy{};
    vault_dpapi_entropy(entropy);
    DATA_BLOB plain{};
    if (!CryptUnprotectData(&in, nullptr, &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &plain)) {
        error = L"Cannot unprotect the vault key with DPAPI (different user profile or corrupted key file). Windows error: " +
                std::to_wstring(GetLastError());
        return false;
    }
    bool ok = plain.pbData != nullptr && plain.cbData == 32;
    std::array<unsigned char, 32> master{};
    if (ok) std::memcpy(master.data(), plain.pbData, master.size());
    if (plain.pbData != nullptr) {
        SecureZeroMemory(plain.pbData, plain.cbData);
        LocalFree(plain.pbData);
    }
    if (!ok) {
        error = L"Vault key has an unexpected format.";
        return false;
    }
    const bool derived = derive_vault_keys(master, keys, error);
    SecureZeroMemory(master.data(), master.size());
    return derived;
}

// ---------------------------------------------------------------------------
// Encrypted vault format:
//   [0..8)    magic "AEGISQ2\n"
//   [8..24)   random IV (16 bytes)
//   [24..N)   AES-256-CBC ciphertext of the PKCS#7-padded plaintext
//   [N..N+32) HMAC-SHA256(mac_key, bytes [0..N))
// ---------------------------------------------------------------------------

bool encrypt_source_to_vault(HANDLE source, HANDLE vault, const VaultKeys& keys,
                             std::array<unsigned char, 32>& digest,
                             std::uint64_t& total_plaintext, std::wstring& error) {
    total_plaintext = 0;
    std::array<unsigned char, kIvSize> iv{};
    if (BCryptGenRandom(nullptr, iv.data(), static_cast<ULONG>(iv.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        error = L"BCryptGenRandom failed while creating the vault IV.";
        return false;
    }
    unsigned char header[kHeaderSize]{};
    std::memcpy(header, kVaultMagic, sizeof(kVaultMagic));
    std::memcpy(header + sizeof(kVaultMagic), iv.data(), iv.size());

    HmacSha256 mac;
    Sha256Hasher sha;
    AesCbc aes;
    if (!mac.init(keys.mac.data(), keys.mac.size(), error) ||
        !sha.init(error) ||
        !aes.init(keys.enc, error) ||
        !mac.update(header, sizeof(header), error)) {
        return false;
    }
    if (!write_all(vault, header, sizeof(header))) {
        error = L"WriteFile failed while writing the vault header (Windows error " +
                std::to_wstring(GetLastError()) + L").";
        return false;
    }

    bool first_block = true;
    auto process_block = [&](const unsigned char* data, std::size_t length) -> bool {
        std::vector<unsigned char> encrypted(length);
        std::size_t produced = 0;
        if (!aes.encrypt(data, length, first_block ? iv.data() : nullptr, encrypted.data(),
                         encrypted.size(), produced, error)) {
            return false;
        }
        first_block = false;
        if (!write_all(vault, encrypted.data(), produced)) {
            error = L"WriteFile failed while writing the encrypted vault copy (Windows error " +
                    std::to_wstring(GetLastError()) + L").";
            return false;
        }
        return mac.update(encrypted.data(), produced, error);
    };

    std::vector<unsigned char> input(kCopyChunk);
    std::vector<unsigned char> pending;
    pending.reserve(kCopyChunk + kAesBlockSize);
    for (;;) {
        DWORD bytes_read = 0;
        if (!ReadFile(source, input.data(), static_cast<DWORD>(input.size()), &bytes_read, nullptr)) {
            error = L"ReadFile failed while copying the source (Windows error " +
                    std::to_wstring(GetLastError()) + L").";
            return false;
        }
        if (bytes_read == 0) break;
        if (!sha.update(input.data(), bytes_read, error)) return false;
        total_plaintext += bytes_read;
        pending.insert(pending.end(), input.begin(), input.begin() + bytes_read);
        while (pending.size() >= kCopyChunk) {
            if (!process_block(pending.data(), kCopyChunk)) return false;
            pending.erase(pending.begin(), pending.begin() + static_cast<std::ptrdiff_t>(kCopyChunk));
        }
    }

    // PKCS#7 padding: always 1..16 bytes.
    const std::size_t pad = kAesBlockSize - (pending.size() % kAesBlockSize);
    pending.insert(pending.end(), pad, static_cast<unsigned char>(pad));
    if (!process_block(pending.data(), pending.size())) return false;

    std::array<unsigned char, 32> tag{};
    if (!sha.finish(digest, error) || !mac.finish(tag, error)) return false;
    if (!write_all(vault, tag.data(), tag.size())) {
        error = L"WriteFile failed while writing the vault authentication tag (Windows error " +
                std::to_wstring(GetLastError()) + L").";
        return false;
    }
    return true;
}

// Opens a vault file, verifies magic and returns its structure.
struct VaultFileLayout {
    std::array<unsigned char, kIvSize> iv{};
    std::uint64_t file_size{0};
    std::uint64_t cipher_bytes{0};
};

bool inspect_vault_handle(HANDLE vault, VaultFileLayout& layout, std::wstring& error) {
    LARGE_INTEGER zero{};
    if (!SetFilePointerEx(vault, zero, nullptr, FILE_BEGIN)) {
        error = L"Cannot seek in the vault file.";
        return false;
    }
    unsigned char header[kHeaderSize]{};
    if (!read_exact(vault, header, sizeof(header))) {
        error = L"Vault file is truncated (missing header).";
        return false;
    }
    if (std::memcmp(header, kVaultMagic, sizeof(kVaultMagic)) != 0) {
        error = L"Vault file does not use the expected encrypted format.";
        return false;
    }
    std::memcpy(layout.iv.data(), header + sizeof(kVaultMagic), layout.iv.size());
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(vault, &size) || size.QuadPart < 0) {
        error = L"Cannot read the vault file size.";
        return false;
    }
    layout.file_size = static_cast<std::uint64_t>(size.QuadPart);
    const std::uint64_t minimum = kHeaderSize + kAesBlockSize + kMacSize;
    if (layout.file_size < minimum) {
        error = L"Vault file is truncated.";
        return false;
    }
    layout.cipher_bytes = layout.file_size - kHeaderSize - kMacSize;
    if (layout.cipher_bytes % kAesBlockSize != 0) {
        error = L"Vault file has an invalid encrypted length.";
        return false;
    }
    return true;
}

// Verifies the vault file from disk: HMAC tag, decryption, PKCS#7 padding and
// SHA-256 of the plaintext. When `destination` is not null the verified
// plaintext is also written to it in the same pass after the MAC succeeds.
// Never writes to `destination` unless the MAC verified first.
bool decrypt_vault_verified(const std::filesystem::path& vault_path,
                            const VaultKeys& keys,
                            HANDLE destination,
                            std::string& plaintext_sha256,
                            std::uint64_t& plaintext_size,
                            std::wstring& error) {
    plaintext_sha256.clear();
    plaintext_size = 0;
    ScopedHandle vault(CreateFileW(vault_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                   FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!vault.valid()) {
        error = L"Cannot open vault file for verification (Windows error " +
                std::to_wstring(GetLastError()) + L").";
        return false;
    }
    VaultFileLayout layout;
    if (!inspect_vault_handle(vault.get(), layout, error)) return false;

    // Pass 1: authenticate header + ciphertext (encrypt-then-MAC).
    {
        LARGE_INTEGER zero{};
        if (!SetFilePointerEx(vault.get(), zero, nullptr, FILE_BEGIN)) {
            error = L"Cannot seek in the vault file.";
            return false;
        }
        HmacSha256 mac;
        if (!mac.init(keys.mac.data(), keys.mac.size(), error)) return false;
        std::vector<unsigned char> buffer(kIoChunk);
        std::uint64_t remaining = layout.file_size - kMacSize;
        while (remaining > 0) {
            const DWORD want = static_cast<DWORD>((std::min)(remaining, static_cast<std::uint64_t>(buffer.size())));
            DWORD got = 0;
            if (!ReadFile(vault.get(), buffer.data(), want, &got, nullptr) || got != want) {
                error = L"Cannot read the vault file for authentication.";
                return false;
            }
            if (!mac.update(buffer.data(), got, error)) return false;
            remaining -= got;
        }
        std::array<unsigned char, 32> stored_tag{};
        std::array<unsigned char, 32> computed_tag{};
        if (!read_exact(vault.get(), stored_tag.data(), stored_tag.size())) {
            error = L"Cannot read the vault authentication tag.";
            return false;
        }
        if (!mac.finish(computed_tag, error)) return false;
        if (!constant_time_equal(stored_tag.data(), computed_tag.data(), stored_tag.size())) {
            error = L"Vault file failed HMAC authentication (file was modified or corrupted).";
            return false;
        }
    }

    // Pass 2: decrypt, check padding, hash (and optionally write) the plaintext.
    {
        LARGE_INTEGER offset{};
        offset.QuadPart = static_cast<LONGLONG>(kHeaderSize);
        if (!SetFilePointerEx(vault.get(), offset, nullptr, FILE_BEGIN)) {
            error = L"Cannot seek in the vault file.";
            return false;
        }
        AesCbc aes;
        Sha256Hasher sha;
        if (!aes.init(keys.enc, error) || !sha.init(error)) return false;
        bool first_block = true;
        std::vector<unsigned char> cipher(kIoChunk);
        std::vector<unsigned char> plain(kIoChunk);
        std::uint64_t remaining = layout.cipher_bytes;
        while (remaining > 0) {
            const std::size_t want = static_cast<std::size_t>(
                (std::min)(remaining, static_cast<std::uint64_t>(cipher.size())));
            if (!read_exact(vault.get(), cipher.data(), want)) {
                error = L"Cannot read the vault ciphertext.";
                return false;
            }
            std::size_t produced = 0;
            if (!aes.decrypt(cipher.data(), want, first_block ? layout.iv.data() : nullptr,
                             plain.data(), plain.size(), produced, error)) {
                return false;
            }
            first_block = false;
            remaining -= want;
            std::size_t output_length = produced;
            if (remaining == 0) {
                // Final block: validate and strip PKCS#7 padding.
                const unsigned char pad = plain[produced - 1];
                if (pad == 0 || pad > kAesBlockSize || pad > produced) {
                    error = L"Vault file failed padding validation.";
                    return false;
                }
                for (std::size_t index = 0; index < pad; ++index) {
                    if (plain[produced - 1 - index] != pad) {
                        error = L"Vault file failed padding validation.";
                        return false;
                    }
                }
                output_length = produced - pad;
            }
            if (output_length > 0) {
                if (!sha.update(plain.data(), output_length, error)) return false;
                if (destination != nullptr && !write_all(destination, plain.data(), output_length)) {
                    error = L"WriteFile failed while restoring the plaintext (Windows error " +
                            std::to_wstring(GetLastError()) + L").";
                    return false;
                }
                plaintext_size += output_length;
            }
        }
        std::array<unsigned char, 32> digest{};
        if (!sha.finish(digest, error)) return false;
        plaintext_sha256 = hex_digest(digest);
    }
    return true;
}

QuarantineResult quarantine_file_impl(const std::filesystem::path& source,
                                      const std::filesystem::path& quarantine_directory,
                                      const std::string& sha256,
                                      const std::string& reason,
                                      const QuarantineTestHooks* hooks,
                                      VaultKeyScope key_scope = VaultKeyScope::CurrentUser) {
    QuarantineResult result;
    const std::string expected_hash = lowercase_ascii(sha256);
    if (!is_valid_sha256(expected_hash)) {
        result.error = L"Cannot quarantine: the expected SHA-256 value is malformed.";
        return result;
    }
    if (source.empty() || quarantine_directory.empty()) {
        result.error = L"Cannot quarantine: source path or quarantine directory is empty.";
        return result;
    }
    if (!ensure_quarantine_directory(quarantine_directory, result.error)) return result;
    if (is_same_or_child_path(source, quarantine_directory)) {
        result.error = L"Cannot quarantine: the source path is inside the quarantine directory.";
        return result;
    }
    if (is_protected_system_path(source)) {
        result.error = L"Refusing to quarantine a file in a protected Windows system location: " +
                       source.wstring();
        return result;
    }

    const DWORD source_attributes = GetFileAttributesW(source.c_str());
    if (source_attributes == INVALID_FILE_ATTRIBUTES) {
        result.error = L"Cannot quarantine: source file does not exist or is inaccessible (Windows error " +
                       std::to_wstring(GetLastError()) + L").";
        return result;
    }
    if ((source_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        result.error = L"Cannot quarantine: the source path is a directory.";
        return result;
    }
    if ((source_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        result.error = L"Cannot quarantine: the source path is a reparse point (symlink/junction).";
        return result;
    }

    // The vault key must be available before anything is written. Creating it
    // is idempotent and safe if two quarantines race.
    VaultKeys keys;
    if (!load_or_create_vault_key(quarantine_directory, true, keys, result.error, key_scope)) return result;

    // DELETE access + no FILE_SHARE_DELETE prevents the original from being
    // renamed or replaced while the vault copy is being produced.
    ScopedHandle source_handle(CreateFileW(
        source.c_str(), GENERIC_READ | DELETE, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!source_handle.valid()) {
        result.error = L"Cannot open source for quarantine (file may be locked or require elevated rights). Windows error: " +
                       std::to_wstring(GetLastError());
        return result;
    }
    BY_HANDLE_FILE_INFORMATION source_info{};
    if (!GetFileInformationByHandle(source_handle.get(), &source_info)) {
        result.error = L"Cannot read source file information. Windows error: " +
                       std::to_wstring(GetLastError());
        return result;
    }
    if ((source_info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        result.error = L"Cannot quarantine: the opened source is a directory or reparse point.";
        return result;
    }
    const std::uint64_t source_size = (static_cast<std::uint64_t>(source_info.nFileSizeHigh) << 32) |
                                      static_cast<std::uint64_t>(source_info.nFileSizeLow);
    const DWORD saved_attributes = source_info.dwFileAttributes & kSettableAttributes;

    GUID identifier{};
    if (CoCreateGuid(&identifier) != S_OK) {
        result.error = L"CoCreateGuid failed; refusing to create a non-unique quarantine name.";
        return result;
    }
    wchar_t guid_text[40]{};
    if (StringFromGUID2(identifier, guid_text, 40) == 0) {
        result.error = L"StringFromGUID2 failed.";
        return result;
    }
    std::wstring safe_guid;
    for (const wchar_t ch : std::wstring(guid_text)) {
        if ((ch >= L'0' && ch <= L'9') || (ch >= L'a' && ch <= L'f') || (ch >= L'A' && ch <= L'F')) {
            safe_guid.push_back(ch);
        }
    }
    if (safe_guid.empty()) {
        result.error = L"Generated quarantine identifier is empty.";
        return result;
    }

    const std::filesystem::path final_vault = quarantine_directory / (safe_guid + L".qtn");
    const std::filesystem::path final_meta = quarantine_directory / (safe_guid + L".qtn.json");
    const std::filesystem::path temp_vault = quarantine_directory / (safe_guid + L".qtn.tmp");
    const std::filesystem::path temp_meta = quarantine_directory / (safe_guid + L".qtn.json.tmp");

    CleanupList cleanup;

    // Step 1: stream source -> temporary vault file, encrypting and hashing the
    // plaintext in the same pass.
    ScopedHandle vault_handle(CreateFileW(temp_vault.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                          FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!vault_handle.valid()) {
        result.error = L"Cannot create temporary vault file. Windows error: " +
                       std::to_wstring(GetLastError());
        return result;
    }
    cleanup.arm(temp_vault);

    std::array<unsigned char, 32> digest{};
    std::uint64_t copied_bytes = 0;
    std::wstring copy_error;
    if (!encrypt_source_to_vault(source_handle.get(), vault_handle.get(), keys, digest, copied_bytes, copy_error)) {
        result.error = L"Quarantine encryption/copy failed: " + copy_error;
        return result;
    }
    if (!FlushFileBuffers(vault_handle.get())) {
        result.error = L"FlushFileBuffers failed on the vault copy. Windows error: " +
                       std::to_wstring(GetLastError());
        return result;
    }
    vault_handle.reset();
    if (copied_bytes != source_size) {
        result.error = L"Quarantine aborted: source size changed while copying.";
        return result;
    }
    if (hex_digest(digest) != expected_hash) {
        result.error = L"Quarantine aborted: file content changed after scanning (SHA-256 mismatch). The original file was not modified.";
        return result;
    }

    // Step 2: re-read the stored copy from disk: HMAC, decryption, padding,
    // SHA-256 and plaintext size.
    if (hooks != nullptr && hooks->fail_vault_verify) {
        result.error = L"Quarantine aborted: simulated vault verification failure (test hook).";
        return result;
    }
    std::string verified_hash;
    std::uint64_t verified_size = 0;
    std::wstring verify_error;
    if (!decrypt_vault_verified(temp_vault, keys, nullptr, verified_hash, verified_size, verify_error) ||
        verified_hash != expected_hash || verified_size != source_size) {
        result.error = L"Quarantine aborted: integrity verification of the stored encrypted copy failed. " + verify_error;
        return result;
    }

    // Step 3: write metadata sidecar (schema 2) to a temporary file, flush, and verify later.
    // The metadata body is authenticated with HMAC-SHA256 using the vault MAC key
    // so that path, timestamp and attribute fields cannot be altered unnoticed.
    const std::string metadata_body =
        "{\"schema\":2,\"original_path\":\"" + json_escape(wide_to_utf8(source.wstring())) +
        "\",\"sha256\":\"" + expected_hash +
        "\",\"reason\":\"" + json_escape(reason) +
        "\",\"size\":" + std::to_string(source_size) +
        ",\"quarantined_at_utc\":\"" + current_utc_timestamp() +
        "\",\"encryption\":\"" + kEncryptionName +
        "\",\"created_time_utc\":" + std::to_string(filetime_to_u64(source_info.ftCreationTime)) +
        ",\"last_write_time_utc\":" + std::to_string(filetime_to_u64(source_info.ftLastWriteTime)) +
        ",\"last_access_time_utc\":" + std::to_string(filetime_to_u64(source_info.ftLastAccessTime)) +
        ",\"attributes\":" + std::to_string(saved_attributes);
    std::array<unsigned char, 32> metadata_tag{};
    if (!hmac_sha256_one_shot(keys.mac.data(), keys.mac.size(),
                              reinterpret_cast<const unsigned char*>(metadata_body.data()),
                              metadata_body.size(), metadata_tag, result.error)) {
        result.error = L"Quarantine aborted: cannot authenticate metadata: " + result.error;
        return result;
    }
    const std::string metadata_json = metadata_body + ",\"metadata_mac\":\"" +
                                      hex_digest(metadata_tag) + "\"}\n";
    {
        ScopedHandle metadata_handle(CreateFileW(temp_meta.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                                  FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!metadata_handle.valid()) {
            result.error = L"Cannot create temporary metadata file. Windows error: " +
                           std::to_wstring(GetLastError());
            return result;
        }
        cleanup.arm(temp_meta);
        if (hooks != nullptr && hooks->fail_metadata_write) {
            result.error = L"Quarantine aborted: simulated metadata write failure (test hook).";
            return result;
        }
        const bool written = write_all(metadata_handle.get(),
                                       reinterpret_cast<const unsigned char*>(metadata_json.data()),
                                       metadata_json.size());
        if (!written || !FlushFileBuffers(metadata_handle.get())) {
            result.error = L"Quarantine aborted: could not write metadata sidecar. Windows error: " +
                           std::to_wstring(GetLastError());
            return result;
        }
    }

    // Step 4: finalize vault copy, then metadata. On failure both are rolled back.
    if (!MoveFileExW(temp_vault.c_str(), final_vault.c_str(), MOVEFILE_WRITE_THROUGH)) {
        result.error = L"Cannot finalize vault file. Windows error: " +
                       std::to_wstring(GetLastError());
        return result;
    }
    cleanup.arm(final_vault);
    if (!MoveFileExW(temp_meta.c_str(), final_meta.c_str(), MOVEFILE_WRITE_THROUGH)) {
        result.error = L"Cannot finalize metadata sidecar; vault file rolled back. Windows error: " +
                       std::to_wstring(GetLastError());
        return result;
    }
    cleanup.arm(final_meta);

    std::string metadata_readback;
    if (!read_small_file(final_meta, 1024U * 1024U, metadata_readback) ||
        metadata_readback != metadata_json) {
        result.error = L"Quarantine aborted: metadata read-back validation failed.";
        return result;
    }

    // Step 5: isolate the original through the already-open handle. The original
    // is removed only now that the stored copy and metadata are verified.
    FILE_DISPOSITION_INFO disposition{};
    disposition.DeleteFile = TRUE;
    if (!SetFileInformationByHandle(source_handle.get(), FileDispositionInfo,
                                    &disposition, sizeof(disposition))) {
        result.error = L"Cannot remove the original file after storing the verified copy; quarantine rolled back. Windows error: " +
                       std::to_wstring(GetLastError());
        return result;
    }
    source_handle.reset();
    if (GetFileAttributesW(source.c_str()) != INVALID_FILE_ATTRIBUTES) {
        result.error = L"Quarantine rolled back: the original file is still present after the delete request.";
        return result;
    }

    cleanup.release();
    result.ok = true;
    result.destination = final_vault;
    return result;
}

} // namespace

QuarantineResult quarantine_file(const std::filesystem::path& source,
                                 const std::filesystem::path& quarantine_directory,
                                 const std::string& sha256,
                                 const std::string& reason,
                                 VaultKeyScope key_scope) {
    try {
        // key_scope is accepted for API compatibility; the vault key file stores its own scope
        // and is always read with the scope recorded in its header. This parameter is only used
        // when creating a new key file (first quarantine in a new vault).
        return quarantine_file_impl(source, quarantine_directory, sha256, reason, nullptr);
    } catch (const std::exception& exception) {
        QuarantineResult result;
        result.error = L"Quarantine failed with an unexpected exception: ";
        result.error += std::wstring(exception.what(), exception.what() + std::char_traits<char>::length(exception.what()));
        return result;
    } catch (...) {
        QuarantineResult result;
        result.error = L"Quarantine failed with an unknown exception.";
        return result;
    }
}

QuarantineResult quarantine_file_for_test(const std::filesystem::path& source,
                                          const std::filesystem::path& quarantine_directory,
                                          const std::string& sha256,
                                          const std::string& reason,
                                          const QuarantineTestHooks& hooks,
                                          VaultKeyScope key_scope) {
    try {
        return quarantine_file_impl(source, quarantine_directory, sha256, reason, &hooks);
    } catch (const std::exception& exception) {
        QuarantineResult result;
        result.error = L"Quarantine failed with an unexpected exception: ";
        result.error += std::wstring(exception.what(), exception.what() + std::char_traits<char>::length(exception.what()));
        return result;
    } catch (...) {
        QuarantineResult result;
        result.error = L"Quarantine failed with an unknown exception.";
        return result;
    }
}

RestoreResult restore_quarantined_file(const std::filesystem::path& quarantined_file) {
    RestoreResult result;
    try {
        const std::filesystem::path given = quarantined_file;
        const std::wstring filename = given.filename().wstring();
        std::filesystem::path vault_path;
        std::filesystem::path metadata_path;
        const std::wstring suffix_qtn = L".qtn";
        const std::wstring suffix_qtn_json = L".qtn.json";
        auto ends_with = [](const std::wstring& text, const std::wstring& suffix) {
            return text.size() >= suffix.size() &&
                   text.compare(text.size() - suffix.size(), suffix.size(), suffix) == 0;
        };
        if (ends_with(filename, suffix_qtn)) {
            vault_path = given;
            metadata_path = std::filesystem::path(given.wstring() + L".json");
        } else if (ends_with(filename, suffix_qtn_json)) {
            metadata_path = given;
            vault_path = std::filesystem::path(given.wstring().substr(0, given.wstring().size() - 5));
        } else {
            result.error = L"Restore expects a .qtn quarantine file or its .qtn.json sidecar.";
            return result;
        }

        bool valid_vault = false;
        {
            const DWORD vault_attributes = GetFileAttributesW(vault_path.c_str());
            valid_vault = vault_attributes != INVALID_FILE_ATTRIBUTES &&
                          (vault_attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0;
        }
        if (!valid_vault) {
            result.error = L"Quarantined file is missing or is not a regular file: " + vault_path.wstring();
            return result;
        }
        {
            const DWORD meta_attributes = GetFileAttributesW(metadata_path.c_str());
            if (meta_attributes == INVALID_FILE_ATTRIBUTES ||
                (meta_attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
                result.error = L"Metadata sidecar is missing or invalid: " + metadata_path.wstring();
                return result;
            }
        }

        std::string metadata_json;
        if (!read_small_file(metadata_path, 1024U * 1024U, metadata_json)) {
            result.error = L"Cannot read quarantine metadata sidecar.";
            return result;
        }
        std::string original_path_utf8;
        std::string recorded_hash;
        if (!extract_json_string(metadata_json, "original_path", original_path_utf8) ||
            !extract_json_string(metadata_json, "sha256", recorded_hash)) {
            result.error = L"Quarantine metadata sidecar is malformed.";
            return result;
        }
        recorded_hash = lowercase_ascii(recorded_hash);
        if (!is_valid_sha256(recorded_hash)) {
            result.error = L"Quarantine metadata contains an invalid SHA-256 value.";
            return result;
        }

        std::uint64_t schema = 1;
        if (extract_json_u64(metadata_json, "schema", schema) && schema != 1 && schema != 2) {
            result.error = L"Quarantine metadata schema " + std::to_wstring(schema) + L" is not supported.";
            return result;
        }
        const bool encrypted = schema == 2;
        std::uint64_t recorded_size = 0;
        bool has_recorded_size = false;
        std::uint64_t created_time = 0;
        std::uint64_t last_write_time = 0;
        std::uint64_t last_access_time = 0;
        std::uint64_t attributes_value = 0;
        const bool has_created = extract_json_u64(metadata_json, "created_time_utc", created_time);
        const bool has_write = extract_json_u64(metadata_json, "last_write_time_utc", last_write_time);
        const bool has_access = extract_json_u64(metadata_json, "last_access_time_utc", last_access_time);
        const bool has_attributes = extract_json_u64(metadata_json, "attributes", attributes_value);
        if (encrypted) {
            std::string encryption;
            if (!extract_json_string(metadata_json, "encryption", encryption) ||
                encryption != kEncryptionName) {
                result.error = L"Quarantine metadata uses an unsupported encryption method.";
                return result;
            }
            if (!extract_json_u64(metadata_json, "size", recorded_size)) {
                result.error = L"Quarantine metadata is missing the plaintext size.";
                return result;
            }
            has_recorded_size = true;
        }

        std::wstring original_path_wide;
        if (!utf8_to_wide(original_path_utf8, original_path_wide) || original_path_wide.empty()) {
            result.error = L"Quarantine metadata contains an invalid original path.";
            return result;
        }
        const std::filesystem::path destination(original_path_wide);
        if (!destination.is_absolute() || destination.root_name().empty()) {
            result.error = L"Quarantine metadata original path is not an absolute path.";
            return result;
        }
        if (is_protected_system_path(destination)) {
            result.error = L"Refusing to restore into a protected Windows system location: " +
                           destination.wstring();
            return result;
        }
        const DWORD destination_attributes = GetFileAttributesW(destination.c_str());
        if (destination_attributes != INVALID_FILE_ATTRIBUTES) {
            result.error = L"Restore destination already exists; refusing to overwrite: " +
                           destination.wstring();
            return result;
        }

        // Verify the vault copy before touching the destination.
        VaultKeys keys;
        if (encrypted) {
            if (!load_or_create_vault_key(vault_path.parent_path(), false, keys, result.error)) {
                return result;
            }
            // Authenticate the sidecar before trusting any field read from it.
            static const std::string kMetaMacMarker = ",\"metadata_mac\":\"";
            const std::size_t marker_position = metadata_json.rfind(kMetaMacMarker);
            std::string metadata_mac;
            if (marker_position == std::string::npos ||
                !extract_json_string(metadata_json, "metadata_mac", metadata_mac) ||
                metadata_mac.size() != 64) {
                result.error = L"Restore aborted: quarantine metadata is missing its authentication tag.";
                return result;
            }
            std::array<unsigned char, 32> expected_tag{};
            bool hex_ok = true;
            for (std::size_t index = 0; index < 64; ++index) {
                const char ch = metadata_mac[index];
                unsigned int nibble = 0;
                if (ch >= '0' && ch <= '9') nibble = static_cast<unsigned int>(ch - '0');
                else if (ch >= 'a' && ch <= 'f') nibble = static_cast<unsigned int>(ch - 'a' + 10);
                else {
                    hex_ok = false;
                    break;
                }
                if (index % 2 == 0) expected_tag[index / 2] = static_cast<unsigned char>(nibble << 4);
                else expected_tag[index / 2] |= static_cast<unsigned char>(nibble);
            }
            std::array<unsigned char, 32> computed_tag{};
            std::wstring mac_error;
            if (!hex_ok ||
                !hmac_sha256_one_shot(keys.mac.data(), keys.mac.size(),
                                      reinterpret_cast<const unsigned char*>(metadata_json.data()),
                                      marker_position, computed_tag, mac_error)) {
                result.error = L"Restore aborted: quarantine metadata failed authentication (sidecar was modified).";
                return result;
            }
            if (!constant_time_equal(expected_tag.data(), computed_tag.data(), expected_tag.size())) {
                result.error = L"Restore aborted: quarantine metadata failed authentication (sidecar was modified).";
                return result;
            }
            std::string verified_hash;
            std::uint64_t verified_size = 0;
            std::wstring verify_error;
            if (!decrypt_vault_verified(vault_path, keys, nullptr, verified_hash, verified_size, verify_error) ||
                verified_hash != recorded_hash ||
                (has_recorded_size && verified_size != recorded_size)) {
                result.error = L"Restore aborted: quarantined file failed integrity verification. " + verify_error;
                return result;
            }
        } else {
            const HashResult vault_hash = calculate_sha256(vault_path, (std::numeric_limits<unsigned long long>::max)());
            if (!vault_hash.ok || lowercase_ascii(vault_hash.sha256) != recorded_hash) {
                result.error = L"Restore aborted: quarantined file failed SHA-256 integrity verification.";
                return result;
            }
        }

        const std::filesystem::path parent = destination.parent_path();
        if (!parent.empty()) {
            std::error_code directory_error;
            std::filesystem::create_directories(parent, directory_error);
            if (directory_error) {
                result.error = L"Cannot create destination directory: " + parent.wstring();
                return result;
            }
        }

        std::wstring warnings;
        ScopedHandle destination_handle(CreateFileW(destination.c_str(), GENERIC_WRITE, 0, nullptr,
                                                    CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!destination_handle.valid()) {
            const DWORD create_error = GetLastError();
            result.error = create_error == ERROR_FILE_EXISTS || create_error == ERROR_ALREADY_EXISTS
                ? L"Restore destination already exists; refusing to overwrite: " + destination.wstring()
                : L"Cannot create restore destination. Windows error: " + std::to_wstring(create_error);
            return result;
        }

        bool copy_ok = true;
        DWORD copy_error_code = ERROR_SUCCESS;
        if (encrypted) {
            std::string written_hash;
            std::uint64_t written_size = 0;
            std::wstring copy_error;
            copy_ok = decrypt_vault_verified(vault_path, keys, destination_handle.get(),
                                             written_hash, written_size, copy_error);
            if (copy_ok && (written_hash != recorded_hash ||
                            (has_recorded_size && written_size != recorded_size))) {
                copy_ok = false;
                copy_error = L"restored bytes did not match the recorded SHA-256/size";
            }
            if (copy_ok) copy_ok = FlushFileBuffers(destination_handle.get()) != FALSE;
            copy_error_code = GetLastError();
            if (!copy_ok && warnings.empty()) warnings = L"Restore copy failed: " + copy_error;
        } else {
            ScopedHandle source_handle(CreateFileW(vault_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                                   OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
            if (!source_handle.valid()) {
                copy_ok = false;
                copy_error_code = GetLastError();
            } else {
                std::vector<unsigned char> buffer(256U * 1024U);
                for (;;) {
                    DWORD bytes_read = 0;
                    if (!ReadFile(source_handle.get(), buffer.data(), static_cast<DWORD>(buffer.size()),
                                  &bytes_read, nullptr)) {
                        copy_ok = false;
                        break;
                    }
                    if (bytes_read == 0) break;
                    if (!write_all(destination_handle.get(), buffer.data(), bytes_read)) {
                        copy_ok = false;
                        break;
                    }
                }
                copy_error_code = GetLastError();
                if (copy_ok && !FlushFileBuffers(destination_handle.get())) copy_ok = false;
                if (!copy_ok && warnings.empty()) warnings = L"Restore copy failed";
            }
        }
        if (!copy_ok) {
            destination_handle.reset();
            DeleteFileW(destination.c_str());
            result.error = warnings.empty() ? L"Restore copy failed." : warnings;
            if (!encrypted) {
                result.error += L" Windows error: " + std::to_wstring(copy_error_code);
            }
            return result;
        }

        // Re-apply recorded timestamps (schema 2) while the handle is open.
        if (encrypted && has_created && has_write && has_access) {
            const FILETIME creation = u64_to_filetime(created_time);
            const FILETIME access = u64_to_filetime(last_access_time);
            const FILETIME write = u64_to_filetime(last_write_time);
            if (!SetFileTime(destination_handle.get(), &creation, &access, &write)) {
                warnings += L" Timestamps could not be restored (Windows error " +
                            std::to_wstring(GetLastError()) + L").";
            }
        }
        destination_handle.reset();

        // Re-apply recorded file attributes (schema 2) after closing the handle,
        // because READONLY would otherwise block handle operations.
        if (encrypted && has_attributes) {
            const DWORD attributes = static_cast<DWORD>(attributes_value) & kSettableAttributes;
            if (attributes != 0 && !SetFileAttributesW(destination.c_str(), attributes)) {
                warnings += L" File attributes could not be restored (Windows error " +
                            std::to_wstring(GetLastError()) + L").";
            }
        }

        const HashResult restored_hash = calculate_sha256(destination, (std::numeric_limits<unsigned long long>::max)());
        if (!restored_hash.ok || lowercase_ascii(restored_hash.sha256) != recorded_hash) {
            SetFileAttributesW(destination.c_str(), FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(destination.c_str());
            result.error = L"Restore aborted: restored bytes failed SHA-256 verification; destination removed.";
            return result;
        }

        if (!DeleteFileW(vault_path.c_str())) {
            const DWORD delete_error = GetLastError();
            SetFileAttributesW(destination.c_str(), FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(destination.c_str());
            result.error = L"Restore rolled back: could not remove the vault copy (Windows error " +
                           std::to_wstring(delete_error) + L").";
            return result;
        }
        const bool metadata_removed = DeleteFileW(metadata_path.c_str()) != FALSE;

        result.ok = true;
        result.restored_path = destination;
        if (!metadata_removed) {
            warnings += L" File restored, but the metadata sidecar could not be removed: " +
                        metadata_path.wstring();
        }
        result.error = warnings;
        return result;
    } catch (const std::exception& exception) {
        RestoreResult failure;
        failure.error = L"Restore failed with an unexpected exception: ";
        failure.error += std::wstring(exception.what(), exception.what() + std::char_traits<char>::length(exception.what()));
        return failure;
    } catch (...) {
        RestoreResult failure;
        failure.error = L"Restore failed with an unknown exception.";
        return failure;
    }
}

} // namespace aegis
