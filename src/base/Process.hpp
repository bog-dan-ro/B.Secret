// SPDX-License-Identifier: GPL-3.0-or-later
// The process flags both programs set once they are running (docs/hardening.md, H5).
#pragma once

#include "base/Error.hpp"

namespace bsecret {

// PR_SET_NO_NEW_PRIVS: no exec can gain privileges; required before Landlock and seccomp.
Result<void> setNoNewPrivs();

// PR_SET_MDWE (memory-deny-write-execute): no mapping can become executable after it was writable.
// false: the kernel lacks it (EINVAL, before 6.3), which is logged, not fatal (H7).
Result<bool> refuseExecGain();

} // namespace bsecret
