// SPDX-License-Identifier: GPL-3.0-or-later
#include "Process.hpp"

#include <cerrno>
#include <sys/prctl.h>

#ifndef PR_SET_MDWE
#  define PR_SET_MDWE 65
#  define PR_MDWE_REFUSE_EXEC_GAIN 1
#endif

namespace bsecret {

Result<void> setNoNewPrivs()
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return fail(Errc::System, errno);
    return {};
}

Result<bool> refuseExecGain()
{
    if (prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0) == 0)
        return true;
    if (errno == EINVAL)
        return false;
    return fail(Errc::System, errno);
}

} // namespace bsecret
