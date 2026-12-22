#!/bin/sh
# blade-test.sh -- on the blade: build this tree natively (ninja) and run the unit tests:
# ctest as root, then every test binary again as bogdan, because root's CAP_IPC_LOCK
# ignores RLIMIT_MEMLOCK (systemd's 8 MiB) and so hides the SecureArena limits.
# bogdan cannot read /root, so the binaries and test data run from /tmp/bsecret-test.
set -eu
src=$(cd "$(dirname "$0")/.." && pwd)
build=$src/build
[ -f "$build/build.ninja" ] || cmake -S "$src" -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DBSECRET_WERROR=ON
ninja -C "$build"
ctest --test-dir "$build" --output-on-failure
rm -rf /tmp/bsecret-test
install -d -m 755 /tmp/bsecret-test
find "$build/tests" -maxdepth 1 -type f -name 'bsecret-*' -perm -u+x -exec install -m 755 {} /tmp/bsecret-test/ \;
cp -P "$build"/src/libbsecret-session.so* /tmp/bsecret-test/ # beside bsecret-test-session, which looks there
cp -r "$src/tests/apdu" /tmp/bsecret-test/ && chmod -R a+rX /tmp/bsecret-test/apdu
install -d -m 755 /tmp/bsecret-test/libexec # bsecret-core finds bsecretd in its own directory
install -m 755 "$build/libexec/bsecret-core" "$build/libexec/bsecretd" /tmp/bsecret-test/libexec/
install -d -m 755 /tmp/bsecret-test/bin
install -m 755 "$build/bin/bsecret" "$build/bin/bsecret-askpass" "$build/bin/pinentry-bsecret" /tmp/bsecret-test/bin/
# The Secret Service tests' bus config, where bogdan can read it.
cp -r "$build/share/bsecret/dbus-1" /tmp/bsecret-test/ && chmod -R a+rX /tmp/bsecret-test/dbus-1
for t in /tmp/bsecret-test/bsecret-test-*; do
    echo "=== $(basename "$t") as bogdan"
    (cd /tmp && runuser -u bogdan -- env BSECRET_TEST_DATA=/tmp/bsecret-test/apdu \
        BSECRET_TEST_PEER=/tmp/bsecret-test/bsecret-peer-helper \
        BSECRET_TEST_CORE=/tmp/bsecret-test/libexec/bsecret-core BSECRET_TEST_CLI=/tmp/bsecret-test/bin/bsecret \
        BSECRET_TEST_BUS_CONFIG=/tmp/bsecret-test/dbus-1/session.conf \
        BSECRET_TEST_ASKPASS=/tmp/bsecret-test/bin/bsecret-askpass \
        BSECRET_TEST_PINENTRY=/tmp/bsecret-test/bin/pinentry-bsecret "$t")
done
