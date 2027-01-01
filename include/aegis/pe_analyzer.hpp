#pragma once

#include "aegis/types.hpp"

#include <filesystem>

namespace aegis {

PeInfo analyze_pe(const std::filesystem::path& file);

} // namespace aegis
