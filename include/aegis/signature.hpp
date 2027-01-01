#pragma once

#include "aegis/types.hpp"

#include <filesystem>
#include <string>

namespace aegis {

struct SignatureResult {
    SignatureStatus status{SignatureStatus::VerificationError};
    std::string detail;
};

SignatureResult verify_authenticode(const std::filesystem::path& file);
const char* to_string(SignatureStatus status) noexcept;

} // namespace aegis
