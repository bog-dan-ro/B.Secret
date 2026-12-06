// SPDX-License-Identifier: GPL-3.0-or-later
// bsecretd: spawned by bsecret-core with the core channel as fd 3 and a cleaned environment.
#include "Broker.hpp"

#include <cstdio>
#include <cstdlib>
#include <sys/prctl.h>
#include <sys/socket.h>

using namespace bsecret;

int main()
{
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0); // no keys here, but client values pass through
    int type = 0;
    socklen_t len = sizeof type;
    if (getsockopt(3, SOL_SOCKET, SO_TYPE, &type, &len) != 0 || type != SOCK_SEQPACKET) {
        std::fputs("bsecretd: fd 3 must be the core channel; bsecret-core starts this program\n", stderr);
        return 2;
    }
    const char *runtime = std::getenv("XDG_RUNTIME_DIR");
    if (!runtime || runtime[0] != '/') {
        std::fputs("bsecretd: XDG_RUNTIME_DIR is not set\n", stderr);
        return 2;
    }
    auto broker = broker::Broker::create(Fd(3), runtime);
    if (!broker) {
        std::fprintf(stderr, "bsecretd: cannot serve %s/bsecret/socket: %s (%ld)\n", runtime,
                     errorText(broker.error().code), broker.error().detail);
        return 1;
    }
    return (*broker)->run();
}
