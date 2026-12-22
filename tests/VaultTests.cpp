// SPDX-License-Identifier: GPL-3.0-or-later
#include "TestUtil.hpp"
#include "custody/Recovery.hpp"
#include "vault/Vault.hpp"
#include "vault/VaultFile.hpp"

#include <cstdlib>
#include <filesystem>
#include <sys/stat.h>

using namespace bsecret;
using namespace bsecret::vault;
using bsecret::test::secure;

namespace {

crypto::Key key(const SecureBuffer &b)
{
    return b.span().first<crypto::kKeySize>();
}

Entry meta(std::string_view owner, std::string label)
{
    Entry e;
    e.owner.assign(owner.begin(), owner.end());
    e.collection = "login";
    e.label = std::move(label);
    e.attributes = { { "service", "ssh" }, { "user", "bogdan" } };
    e.contentType = "text/plain";
    e.policy = 0x12;
    return e;
}

// A vault with one recovery recipient (the software test custody: a fixed key) and two secrets.
struct Fixture
{
    SecureBuffer master = secure(kMasterSize, 0x4d);
    SecureBuffer recoveryKey = secure(custody::kRecoveryKeySize, 0x52);
    Vault vault = newVault();
    SecretId a{}, b{};

    Fixture()
    {
        auto r = custody::recoveryRecipient(recoveryKey.span(), vault.id, key(master));
        REQUIRE(r);
        vault.recipients.push_back(std::move(*r));
        auto ida = putSecret(vault, key(master), meta("exe:/usr/bin/ksshaskpass", "key passphrase"), view("hunter2"));
        auto idb = putSecret(vault, key(master), meta("exe:/usr/bin/other", "token"), view("s3cret-token"));
        REQUIRE(ida);
        REQUIRE(idb);
        a = *ida;
        b = *idb;
    }

    Bytes write()
    {
        auto bytes = writeVault(vault, key(master));
        REQUIRE(bytes);
        return *bytes;
    }
};

std::string value(const SecureBuffer &b)
{
    return text(b.span());
}

} // namespace

TEST_CASE("Round trip: recipient unwrap, FileMAC, index, values")
{
    Fixture f;
    const Bytes file = f.write();
    CHECK(f.vault.epoch == 1);

    auto outer = readOuter(file);
    REQUIRE(outer);
    CHECK(outer->header.version == 1);
    CHECK(outer->header.epoch == 1);
    CHECK(outer->header.id == f.vault.id);
    REQUIRE(outer->recipients.size() == 1);
    CHECK(outer->recipients[0].type == kTypeRecovery);

    auto master = custody::recoveryUnwrap(f.recoveryKey.span(), outer->recipients[0], outer->header.id);
    REQUIRE(master);
    CHECK(crypto::equal(master->span(), f.master.span()));

    auto vault = openVault(file, key(*master));
    REQUIRE(vault);
    REQUIRE(vault->entries.size() == 2);
    const Entry &e = vault->entries[0];
    CHECK(e.id == f.a);
    CHECK(text(e.owner) == "exe:/usr/bin/ksshaskpass");
    CHECK(e.collection == "login");
    CHECK(e.label == "key passphrase");
    REQUIRE(e.attributes.size() == 2);
    CHECK(e.attributes[1].name == "user");
    CHECK(e.attributes[1].value == "bogdan");
    CHECK(e.contentType == "text/plain");
    CHECK(e.policy == 0x12);
    CHECK(e.recordVersion == 1);
    CHECK(e.created > 0);

    auto va = getSecret(*vault, key(*master), view("exe:/usr/bin/ksshaskpass"), f.a);
    auto vb = getSecret(*vault, key(*master), view("exe:/usr/bin/other"), f.b);
    REQUIRE(va);
    REQUIRE(vb);
    CHECK(value(*va) == "hunter2");
    CHECK(value(*vb) == "s3cret-token");
}

TEST_CASE("Another owner's secret fails at the data-key unwrap")
{
    Fixture f;
    auto wrong = getSecret(f.vault, key(f.master), view("exe:/usr/bin/other"), f.a);
    REQUIRE_FALSE(wrong);
    CHECK(wrong.error().code == Errc::AuthFailed);
    SecretId missing{};
    CHECK(getSecret(f.vault, key(f.master), view("exe:/usr/bin/other"), missing).error().code == Errc::NotFound);
}

TEST_CASE("Wrong master: FileMAC refuses")
{
    Fixture f;
    const Bytes file = f.write();
    const SecureBuffer other = secure(kMasterSize, 0x4e);
    auto v = openVault(file, key(other));
    REQUIRE_FALSE(v);
    CHECK(v.error().code == Errc::AuthFailed);
}

TEST_CASE("Every single-bit change, truncation or extension is refused")
{
    Fixture f;
    const Bytes file = f.write();
    REQUIRE(openVault(file, key(f.master)));
    for (size_t i = 0; i < file.size(); ++i) {
        Bytes bad = file;
        bad[i] ^= static_cast<uint8_t>(1u << (i % 8));
        CHECK_FALSE(openVault(bad, key(f.master)));
    }
    for (size_t n = 0; n < file.size(); n += 7)
        CHECK_FALSE(readOuter(ByteView(file).first(n)));
    Bytes longer = file;
    longer.push_back(0);
    CHECK(readOuter(longer).error().code == Errc::Malformed);
}

TEST_CASE("Epochs: +1 per write; records keep the epoch they were written at")
{
    Fixture f;
    f.write();
    auto c = putSecret(f.vault, key(f.master), meta("exe:/usr/bin/third", "later"), view("v3"));
    REQUIRE(c);
    const Bytes file = f.write();
    CHECK(f.vault.epoch == 2);
    auto v = openVault(file, key(f.master));
    REQUIRE(v);
    CHECK(v->epoch == 2);
    CHECK(v->entries[0].recordVersion == 1);
    CHECK(v->entries[2].recordVersion == 2);
    auto old = getSecret(*v, key(f.master), view("exe:/usr/bin/ksshaskpass"), f.a);
    auto later = getSecret(*v, key(f.master), view("exe:/usr/bin/third"), *c);
    REQUIRE(old);
    REQUIRE(later);
    CHECK(value(*later) == "v3");
}

TEST_CASE("Value sizes round trip; records are padded to 64-byte blocks")
{
    Fixture f;
    for (size_t n : std::initializer_list<size_t>{ 0, 1, 63, 64, 1000 }) {
        const std::string v(n, 'x');
        auto id = putSecret(f.vault, key(f.master), meta("o", "sized"), view(v));
        REQUIRE(id);
        CHECK((f.vault.entries.back().record.size() - 40) % 64 == 0);
        auto back = getSecret(f.vault, key(f.master), view("o"), *id);
        REQUIRE(back);
        CHECK(value(*back) == v);
    }
    const std::string huge(kMaxSecret + 1, 'x');
    CHECK(putSecret(f.vault, key(f.master), meta("o", "huge"), view(huge)).error().code == Errc::TooLarge);
}

TEST_CASE("Metadata bounds")
{
    Fixture f;
    CHECK(putSecret(f.vault, key(f.master), meta("", "x"), view("v")).error().code == Errc::Malformed);
    CHECK(putSecret(f.vault, key(f.master), meta(std::string(256, 'o'), "x"), view("v")).error().code
          == Errc::TooLarge);
    Entry big = meta("o", "x");
    big.attributes.push_back({ std::string(256, 'n'), "v" });
    CHECK(putSecret(f.vault, key(f.master), big, view("v")).error().code == Errc::TooLarge);
}

namespace {

// Rewrites a header field of a written file (readOuter does not check the MAC).
Bytes patched(Bytes file, size_t offset, ByteView value)
{
    std::copy(value.begin(), value.end(), file.begin() + static_cast<std::ptrdiff_t>(offset));
    return file;
}

Errc outerError(const Bytes &file)
{
    auto r = readOuter(file);
    REQUIRE_FALSE(r);
    return r.error().code;
}

} // namespace

TEST_CASE("Header checks")
{
    Fixture f;
    const Bytes file = f.write();
    CHECK(outerError(patched(file, 0, view("BSECRET!"))) == Errc::Malformed);
    CHECK(outerError(patched(file, 8, test::hex("0200"))) == Errc::Unsupported);
    CHECK(outerError(patched(file, 10, test::hex("0200"))) == Errc::Unsupported);
    CHECK(outerError(patched(file, 12, test::hex("02000000"))) == Errc::Unsupported); // bit 0 is single sign-on
    CHECK(outerError(patched(file, 12, test::hex("00000080"))) == Errc::Unsupported);
    CHECK(outerError(patched(file, 40, test::hex("0000"))) == Errc::Malformed);
    CHECK(outerError(patched(file, 40, test::hex("1100"))) == Errc::Malformed);
    CHECK(outerError(patched(file, 42, test::hex("0100"))) == Errc::Malformed);
    CHECK(outerError(patched(file, 44, test::hex("01000100"))) == Errc::TooLarge);
    CHECK(outerError(patched(file, 48, test::hex("0100000100000000"))) == Errc::TooLarge);
    CHECK(outerError(patched(file, 56, test::hex("0000000001000000"))) == Errc::TooLarge);
}

TEST_CASE("Single sign-on: header flags bit 0, authenticated; off writes 0")
{
    Fixture f;
    CHECK_FALSE(f.vault.sso);
    Bytes file = f.write();
    CHECK(Bytes(file.begin() + 12, file.begin() + 16) == test::hex("00000000"));
    f.vault.sso = true;
    file = f.write();
    CHECK(Bytes(file.begin() + 12, file.begin() + 16) == test::hex("01000000"));
    auto outer = readOuter(file);
    REQUIRE(outer);
    CHECK(outer->header.flags == kFlagSso);
    auto opened = openVault(file, key(f.master));
    REQUIRE(opened);
    CHECK(opened->sso);
    // Only the core, with the master, can turn it off: the header is under the FileMAC and is the index's AAD.
    CHECK(openVault(patched(file, 12, test::hex("00000000")), key(f.master)).error().code == Errc::AuthFailed);
    f.vault.sso = false;
    auto off = openVault(f.write(), key(f.master));
    REQUIRE(off);
    CHECK_FALSE(off->sso);
}

TEST_CASE("Recipients: unknown non-critical kept, unknown critical refused, PIV slots restricted")
{
    Fixture f;
    f.vault.recipients.push_back(Recipient{ 0x7777, 0, Bytes(80, 0xAB) });
    const Bytes file = f.write();
    auto v = openVault(file, key(f.master));
    REQUIRE(v);
    REQUIRE(v->recipients.size() == 2);
    CHECK(v->recipients[1].type == 0x7777);
    CHECK(v->recipients[1].body == Bytes(80, 0xAB));

    f.vault.recipients[1].flags = kRecipientCritical;
    CHECK(outerError(f.write()) == Errc::Unsupported);
    f.vault.recipients[1].flags = 0x0002;
    CHECK(outerError(f.write()) == Errc::Malformed);
    f.vault.recipients[1] = Recipient{ 0x7777, 0, Bytes(kWrapSize - 1) };
    CHECK(outerError(f.write()) == Errc::Malformed);

    Bytes point(97, 0x11);
    point[0] = 0x04;
    PivBody piv{ 0x82, kAlgP384, point, point, view("main card") };
    Recipient r{ kTypePivP384, 0, pivPrefix(piv) };
    r.body.resize(r.body.size() + kWrapSize);
    CHECK(checkRecipient(r));
    for (int slot : { 0x81, 0x96, 0x9A, 0x9C, 0x9D }) {
        piv.slot = static_cast<uint8_t>(slot);
        r.body = pivPrefix(piv);
        r.body.resize(r.body.size() + kWrapSize);
        CHECK(checkRecipient(r).error().code == Errc::Malformed);
    }
    piv.slot = 0x82;
    piv.alg = 0x11; // a P-256 algorithm byte in a type 2 body
    r.body = pivPrefix(piv);
    r.body.resize(r.body.size() + kWrapSize);
    CHECK_FALSE(checkRecipient(r));

    // Type 1 (P-256) is retired: refused whatever its body, critical or not, so a vault holding one
    // does not open.
    Bytes p256(65, 0x11);
    p256[0] = 0x04;
    Writer body;
    for (uint8_t b : { uint8_t{ 0x82 }, uint8_t{ 0x11 } })
        body.u8(b);
    body.bytes(p256);
    body.bytes(p256);
    body.u8(0);
    Recipient old{ kTypePivP256, 0, body.take() };
    old.body.resize(old.body.size() + kWrapSize);
    CHECK(checkRecipient(old).error().code == Errc::Unsupported);
    CHECK_FALSE(parsePiv(old));
    f.vault.recipients[1] = old;
    CHECK(outerError(f.write()) == Errc::Unsupported);
}

TEST_CASE("TPM recipient codec: u16 length || TPM2B_PUBLIC, u16 length || TPM2B_PRIVATE, pcrs u8 = 0")
{
    const Bytes pub(48, 0x50), priv(160, 0x70);
    auto recipient = [](Bytes prefix) {
        Recipient r{ kTypeTpm, 0, std::move(prefix) };
        r.body.resize(r.body.size() + kWrapSize);
        return r;
    };
    const Bytes prefix = tpmPrefix({ pub, priv });
    CHECK(prefix.size() == 2 + pub.size() + 2 + priv.size() + 1);
    const Recipient good = recipient(prefix);
    REQUIRE(checkRecipient(good));
    const auto body = parseTpm(good);
    REQUIRE(body);
    CHECK(std::ranges::equal(body->publicArea, pub));
    CHECK(std::ranges::equal(body->privateArea, priv));

    Bytes pcrs = prefix;
    pcrs.back() = 1;
    Bytes longer = prefix;
    longer.push_back(0);
    Bytes truncated = prefix;
    truncated.pop_back();
    Bytes overlong = prefix;
    overlong[0] = 0xFF; // public length runs past the body
    for (const Bytes &bad : { pcrs, longer, truncated, overlong, tpmPrefix({ {}, priv }), tpmPrefix({ pub, {} }) }) {
        const Recipient r = recipient(bad);
        CHECK_FALSE(parseTpm(r));
        CHECK(checkRecipient(r).error().code == Errc::Malformed);
    }
}

TEST_CASE("Vault file: lock, atomic write, read back, modes")
{
    char tmpl[] = "/tmp/bsecret-test-XXXXXX";
    REQUIRE(mkdtemp(tmpl));
    const std::string dir = std::string(tmpl) + "/bsecret";
    {
        auto lock = lockVault(dir);
        REQUIRE(lock);
        auto second = lockVault(dir);
        REQUIRE_FALSE(second);
        CHECK(second.error().code == Errc::Busy);

        CHECK(readVaultFile(dir).error().code == Errc::NotFound);
        Fixture f;
        const Bytes file = f.write();
        REQUIRE(writeVaultFile(dir, file));
        auto back = readVaultFile(dir);
        REQUIRE(back);
        CHECK(*back == file);
        REQUIRE(writeVaultFile(dir, file));

        struct stat st;
        REQUIRE(stat(dir.c_str(), &st) == 0);
        CHECK((st.st_mode & 0777) == 0700);
        REQUIRE(stat((dir + "/vault").c_str(), &st) == 0);
        CHECK((st.st_mode & 0777) == 0600);
        size_t files = 0;
        for (const auto &entry : std::filesystem::directory_iterator(dir)) {
            (void)entry;
            ++files;
        }
        CHECK(files == 2); // vault and vault.lock: no temporary left behind
    }
    CHECK(lockVault(dir)); // released with the Fd
    std::filesystem::remove_all(tmpl);
}

TEST_CASE("lockVault creates missing parents 0700 (a fresh account has no ~/.local/share)")
{
    char tmpl[] = "/tmp/bsecret-parents-XXXXXX";
    REQUIRE(mkdtemp(tmpl));
    const std::string root = tmpl;
    const std::string dir = root + "/data/deeper/bsecret";
    {
        auto lock = lockVault(dir);
        REQUIRE(lock);
        for (const std::string &d : { root + "/data", root + "/data/deeper", dir }) {
            struct stat st;
            REQUIRE(stat(d.c_str(), &st) == 0);
            CHECK((st.st_mode & 07777) == 0700);
        }
    }
    // An existing directory keeps its mode.
    REQUIRE(chmod((root + "/data").c_str(), 0755) == 0);
    {
        auto lock = lockVault(dir);
        REQUIRE(lock);
        struct stat st;
        REQUIRE(stat((root + "/data").c_str(), &st) == 0);
        CHECK((st.st_mode & 07777) == 0755);
    }
    std::filesystem::remove_all(root);
}

TEST_CASE("A new master (rotation): every data key wrapped again, records unchanged; the old master opens nothing")
{
    Fixture f;
    const SecureBuffer next = secure(kMasterSize, 0x6e);
    const std::vector<Entry> before = f.vault.entries;
    REQUIRE(rewrapKeys(f.vault, key(f.master), key(next)));
    REQUIRE(f.vault.entries.size() == 2);
    for (size_t i = 0; i < 2; ++i) {
        CHECK(f.vault.entries[i].record == before[i].record); // the value's encryption is untouched
        CHECK(f.vault.entries[i].wrappedKey != before[i].wrappedKey);
        CHECK(f.vault.entries[i].recordVersion == before[i].recordVersion);
    }
    auto a = getSecret(f.vault, key(next), view("exe:/usr/bin/ksshaskpass"), f.a);
    REQUIRE(a);
    CHECK(value(*a) == "hunter2");
    CHECK(getSecret(f.vault, key(f.master), view("exe:/usr/bin/ksshaskpass"), f.a).error().code == Errc::AuthFailed);

    // Written under the new master, the file opens with it and not with the old one.
    auto bytes = writeVault(f.vault, key(next));
    REQUIRE(bytes);
    CHECK(openVault(*bytes, key(f.master)).error().code == Errc::AuthFailed);
    auto opened = openVault(*bytes, key(next));
    REQUIRE(opened);
    auto b = getSecret(*opened, key(next), view("exe:/usr/bin/other"), f.b);
    REQUIRE(b);
    CHECK(value(*b) == "s3cret-token");

    // A wrong "from" changes nothing.
    const std::vector<Entry> now = f.vault.entries;
    CHECK(rewrapKeys(f.vault, key(f.master), key(next)).error().code == Errc::AuthFailed);
    CHECK(f.vault.entries.front().wrappedKey == now.front().wrappedKey);
}
