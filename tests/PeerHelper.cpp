// SPDX-License-Identifier: GPL-3.0-or-later
// bsecret-peer-helper SOCKET: connects to the AF_UNIX socket, writes one byte, then waits until the
// other side closes. The exec'd peer for tests/IdentityTests.cpp.
#include <cstdio>
#include <cstring>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    sockaddr_un addr{};
    if (argc != 2 || std::strlen(argv[1]) >= sizeof addr.sun_path) {
        std::fprintf(stderr, "usage: %s SOCKET\n", argv[0]);
        return 2;
    }
    addr.sun_family = AF_UNIX;
    std::strcpy(addr.sun_path, argv[1]);
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0 || connect(fd, reinterpret_cast<const sockaddr *>(&addr), sizeof addr) != 0)
        return 1;
    char byte = 'x';
    if (write(fd, &byte, 1) != 1)
        return 1;
    while (read(fd, &byte, 1) > 0) { }
    return 0;
}
