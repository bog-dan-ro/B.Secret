// SPDX-License-Identifier: GPL-3.0-or-later
#include "base/Bytes.hpp"
#include "base/Fd.hpp"

#include <doctest/doctest.h>

#include <cerrno>
#include <cstdint>
#include <fcntl.h>
#include <limits>
#include <unistd.h>

using namespace bsecret;

TEST_CASE("Writer emits little-endian; Reader reads it back")
{
    Writer w;
    w.u8(0x01);
    w.u16(0x0302);
    w.u32(0x07060504);
    w.u64(0x0f0e0d0c0b0a0908);
    const uint8_t tail[] = { 0xaa, 0xbb };
    w.bytes(tail);
    const Bytes &out = w.data();
    REQUIRE(out.size() == 17);
    for (uint8_t i = 0; i < 15; ++i)
        CHECK(out[i] == i + 1);

    Reader r(out);
    CHECK(r.u8() == 0x01);
    CHECK(r.u16() == 0x0302);
    CHECK(r.u32() == 0x07060504);
    CHECK(r.u64() == 0x0f0e0d0c0b0a0908);
    ByteView b = r.bytes(2);
    CHECK(b.size() == 2);
    CHECK(b[1] == 0xbb);
    CHECK(r.atEnd());
    CHECK(r.ok());
}

TEST_CASE("Reader fails for good on an overrun")
{
    const uint8_t data[] = { 1, 2, 3 };
    Reader r(data);
    CHECK(r.u16() == 0x0201);
    CHECK(r.u16() == 0); // one byte left: fails, reads nothing
    CHECK_FALSE(r.ok());
    CHECK(r.u8() == 0); // the byte that was there is not returned any more
    CHECK(r.remaining() == 0);
    CHECK_FALSE(r.atEnd());
}

TEST_CASE("Reader::bytes with a huge length does not wrap")
{
    const uint8_t data[] = { 1, 2, 3, 4 };
    Reader r(data);
    r.u8();
    CHECK(r.bytes(std::numeric_limits<size_t>::max()).empty());
    CHECK_FALSE(r.ok());
}

TEST_CASE("Reader::fail marks the input invalid")
{
    const uint8_t data[] = { 1, 2 };
    Reader r(data);
    r.u8();
    r.fail();
    CHECK_FALSE(r.ok());
    CHECK(r.u8() == 0);
}

TEST_CASE("Fd closes on destruction and moves ownership")
{
    int raw = -1;
    {
        Fd a(open("/dev/null", O_RDONLY | O_CLOEXEC));
        REQUIRE(a);
        raw = a.get();
        Fd b(std::move(a));
        CHECK_FALSE(a);
        CHECK(b.get() == raw);
    }
    errno = 0;
    CHECK(fcntl(raw, F_GETFD) == -1);
    CHECK(errno == EBADF);

    Fd c(open("/dev/null", O_RDONLY | O_CLOEXEC));
    int kept = c.release();
    CHECK_FALSE(c);
    CHECK(fcntl(kept, F_GETFD) != -1);
    close(kept);
}
