// SPDX-License-Identifier: GPL-3.0-or-later
// The vault on disk: <dir>/vault (dir 0700, file 0600), written only by the holder of the lock.
#pragma once

#include "base/Bytes.hpp"
#include "base/Error.hpp"
#include "base/Fd.hpp"

#include <string>

namespace bsecret::vault {

// Creates dir and any missing parent (0700) and takes an exclusive flock on dir/vault.lock, held while the
// returned Fd lives. Errc::Busy if another process (a second core of the same user) holds it.
Result<Fd> lockVault(const std::string &dir);
// dir/vault, refused above the largest file the format allows. Errc::NotFound if there is none.
Result<Bytes> readVaultFile(const std::string &dir);
// Replaces dir/vault: vault.tmp-XXXXXX (O_EXCL, 0600), fsync, rename over vault, fsync dir.
// A crash leaves either the old or the new file.
Result<void> writeVaultFile(const std::string &dir, ByteView bytes);

} // namespace bsecret::vault
