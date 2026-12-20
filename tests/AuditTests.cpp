// SPDX-License-Identifier: GPL-3.0-or-later
// The audit log's value escaping (src/base/Audit.hpp): a value cannot forge a field or a line.
#include "base/Audit.hpp"

#include <doctest/doctest.h>

using namespace bsecret;

TEST_CASE("An audit value keeps printable ASCII and escapes the rest as \\xHH")
{
    CHECK(audit::escape("/usr/bin/secret-tool") == "/usr/bin/secret-tool");
    CHECK(audit::escape("/tmp/a b") == "/tmp/a\\x20b");
    CHECK(audit::escape("x result=ok") == "x\\x20result\\x3dok"); // no forged field
    CHECK(audit::escape("x\nbsecret-core: unlock") == "x\\x0absecret-core:\\x20unlock"); // no forged line
    CHECK(audit::escape("\"q\\") == "\\x22q\\x5c");
    CHECK(audit::escape(std::string_view("\0\x7f\xc3\xa9", 4)) == "\\x00\\x7f\\xc3\\xa9");
    CHECK(audit::escape("") == "");
}

TEST_CASE("Audit ids are lowercase hex; errors have short names")
{
    const uint8_t id[] = { 0x00, 0x1f, 0xab, 0xff };
    CHECK(audit::hex(id) == "001fabff");
    CHECK(std::string(audit::errorName(Errc::NotFound)) == "not-found");
    CHECK(std::string(audit::errorName(Errc::PinRefused)) == "pin-refused");
    CHECK(std::string(audit::errorName(static_cast<Errc>(200))) == "unknown");
}
