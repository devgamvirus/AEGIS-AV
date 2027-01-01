#include "aegis/signature.hpp"

#include <windows.h>
#include <wintrust.h>
#include <softpub.h>

#pragma comment(lib, "wintrust.lib")

namespace aegis {

SignatureResult verify_authenticode(const std::filesystem::path& file) {
    SignatureResult result;
    WINTRUST_FILE_INFO file_info{};
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = file.c_str();

    WINTRUST_DATA trust_data{};
    trust_data.cbStruct = sizeof(trust_data);
    trust_data.dwUIChoice = WTD_UI_NONE;
    trust_data.fdwRevocationChecks = WTD_REVOKE_NONE;
    trust_data.dwUnionChoice = WTD_CHOICE_FILE;
    trust_data.pFile = &file_info;
    trust_data.dwStateAction = WTD_STATEACTION_VERIFY;
    trust_data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG status = WinVerifyTrust(nullptr, &policy, &trust_data);
    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    (void)WinVerifyTrust(nullptr, &policy, &trust_data);

    if (status == ERROR_SUCCESS) {
        result.status = SignatureStatus::Valid;
        result.detail = "Authenticode signature accepted by WinVerifyTrust; network revocation retrieval is disabled.";
    } else if (status == TRUST_E_NOSIGNATURE || status == TRUST_E_SUBJECT_FORM_UNKNOWN ||
               status == TRUST_E_PROVIDER_UNKNOWN) {
        result.status = SignatureStatus::NotSigned;
        result.detail = "No supported Authenticode signature was found.";
    } else if (status == TRUST_E_BAD_DIGEST || status == TRUST_E_EXPLICIT_DISTRUST ||
               status == CERT_E_UNTRUSTEDROOT || status == CERT_E_CHAINING) {
        result.status = SignatureStatus::Invalid;
        result.detail = "Authenticode verification failed; HRESULT=" + std::to_string(static_cast<unsigned long>(status));
    } else {
        result.status = SignatureStatus::VerificationError;
        result.detail = "Authenticode verification could not complete; HRESULT=" + std::to_string(static_cast<unsigned long>(status));
    }
    return result;
}

const char* to_string(SignatureStatus status) noexcept {
    switch (status) {
    case SignatureStatus::NotApplicable: return "not_applicable";
    case SignatureStatus::Valid: return "valid";
    case SignatureStatus::NotSigned: return "not_signed";
    case SignatureStatus::Invalid: return "invalid";
    case SignatureStatus::VerificationError: return "verification_error";
    }
    return "unknown";
}

} // namespace aegis
