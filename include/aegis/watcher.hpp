#pragma once

#include "aegis/scanner.hpp"

#include <atomic>
#include <filesystem>
#include <string>

namespace aegis {

// Performs an initial scan, then monitors one directory tree using ReadDirectoryChangesW
// plus a periodic metadata reconciliation pass.
//
// Threading model:
//   - The calling thread performs the initial scan, then pumps directory notifications.
//   - A worker thread performs debounced, retried file scans.
//   - A reconciler thread periodically enumerates the tree as a recovery path for
//     missed, coalesced, or overflowed notifications.
//   - A small bridge thread translates the atomic stop flag into an internal stop event
//     so shutdown is prompt and ordered.
//
// `callback` may be invoked from the calling thread (initial scan) and from internal
// worker threads (change processing). It must be thread-safe, must not block for long
// periods, and must not call back into watch_directory().
//
// This is a user-mode notification scanner. It does not block execution, does not
// intercept file creation before another process can open the file, and does not
// provide kernel minifilter protection. It does not guarantee real-time protection.
bool watch_directory(const std::filesystem::path& directory,
                     const ScanOptions& scan_options,
                     const HashDatabase& database,
                     const std::atomic_bool& stop_requested,
                     const ScanCallback& callback,
                     std::wstring& error);

} // namespace aegis
