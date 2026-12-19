// SPDX-License-Identifier: GPL-3.0-or-later
// bsecretd: spawned by bsecret-core with the core channel as fd 3 and a cleaned environment. Once its
// socket and bus connection are up it sets no_new_privs and MDWE; it is not landlocked and has no
// namespaces: Landlock refuses the /proc/<pid>/exe reads that identify its clients (docs/hardening.md).
#include "Broker.hpp"
#include "base/Audit.hpp"
#include "base/Process.hpp"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <unistd.h>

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
    if (chdir("/") != 0)
        return 1;
    audit::open("bsecretd");
    const char *runtime = std::getenv("XDG_RUNTIME_DIR");
    if (!runtime || runtime[0] != '/') {
        std::fputs("bsecretd: XDG_RUNTIME_DIR is not set\n", stderr);
        return 2;
    }
    const char *agent = std::getenv("BSECRET_SSH_AGENT"); // B.QS's setting, through bsecret-core
    auto broker = broker::Broker::create(Fd(3), runtime, agent && std::string_view(agent) == "1");
    if (!broker) {
        std::fprintf(stderr, "bsecretd: cannot serve %s/bsecret/socket: %s (%ld)\n", runtime,
                     errorText(broker.error().code), broker.error().detail);
        return 1;
    }
    auto nnp = setNoNewPrivs();
    auto mdwe = nnp ? refuseExecGain() : Result<bool>(std::unexpected(nnp.error()));
    if (!mdwe) {
        const std::string detail = std::to_string(mdwe.error().detail);
        audit::event("start", { { "result", audit::errorName(mdwe.error().code) }, { "detail", detail } });
        return 1;
    }
    audit::event("start", { { "applied", *mdwe ? "nnp,mdwe" : "nnp" }, { "missing", *mdwe ? "-" : "mdwe" } });
    return (*broker)->run();
}
