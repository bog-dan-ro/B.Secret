// SPDX-License-Identifier: GPL-3.0-or-later
// The three protocols' codecs (docs/protocols.md): exact bytes for one message per channel, round
// trips of every message, and every bound.
#include "Hex.hpp"
#include "proto/CoreChannel.hpp"
#include "proto/Native.hpp"
#include "proto/Prompt.hpp"

#include <doctest/doctest.h>

#include <deque>
#include <string>

using namespace bsecret;
using namespace bsecret::proto;
using bsecret::test::hex;

namespace {

std::vector<uint8_t> g_buffer(kMaxCoreMessage + 16);

std::span<uint8_t> buffer()
{
    return g_buffer;
}

Bytes copy(ByteView b)
{
    return { b.begin(), b.end() };
}

// Decoders return views into the message: keep each decoded message alive for the whole run.
std::deque<Bytes> g_kept;
ByteView keep(Bytes b)
{
    return g_kept.emplace_back(std::move(b));
}

template <typename T>
Bytes encoded(const Result<T> &r)
{
    REQUIRE(r);
    return copy(*r);
}

SecretId someId()
{
    SecretId id;
    for (size_t i = 0; i < id.size(); ++i)
        id[i] = static_cast<uint8_t>(0xA0 + i);
    return id;
}

Request roundTrip(const Request &request)
{
    const ByteView bytes = keep(encoded(encodeRequest(buffer(), 7, request)));
    auto decoded = decodeRequest(bytes);
    REQUIRE(decoded);
    CHECK(decoded->header.type == static_cast<uint16_t>(opOf(request)));
    CHECK(decoded->header.id == 7);
    // Canonical: decoding and encoding again gives the same bytes.
    CHECK(encoded(encodeRequest(buffer(), 7, decoded->request)) == copy(bytes));
    return decoded->request;
}

// Every prefix of a valid message is refused.
template <typename Decode>
void checkTruncations(const Bytes &message, Decode decode)
{
    for (size_t n = 0; n < message.size(); ++n)
        CHECK_FALSE(decode(ByteView(message).first(n)));
}

} // namespace

TEST_CASE("Native wire bytes: header type | flags | id, little-endian; a Get request")
{
    const Bytes get = encoded(encodeRequest(buffer(), 0x12345678, GetRequest{ someId() }));
    CHECK(get == hex("0400 0000 78563412 a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"));
    const Bytes error = encoded(encodeError(buffer(), Op::Get, 0x12345678, { Errc::PinRefused, 4 }));
    CHECK(error == hex("0480 0000 78563412 0b 04000000"));
}

TEST_CASE("Native requests round trip")
{
    roundTrip(StatusRequest{});
    roundTrip(LockRequest{});
    CHECK(std::get<GetRequest>(roundTrip(GetRequest{ someId() })).id == someId());
    CHECK(std::get<DeleteRequest>(roundTrip(DeleteRequest{ someId() })).id == someId());

    const Bytes value(100, 0x5a);
    StoreRequest store{ true, "login", "ssh key", { { "service", "ssh" }, { "user", "bogdan" } }, "text/plain", value };
    const auto s = std::get<StoreRequest>(roundTrip(store));
    CHECK(s.replace);
    CHECK(s.collection == "login");
    CHECK(s.label == "ssh key");
    REQUIRE(s.attributes.size() == 2);
    CHECK(s.attributes[1].name == "user");
    CHECK(s.attributes[1].value == "bogdan");
    CHECK(s.contentType == "text/plain");
    CHECK(copy(s.value) == value);

    const auto q = std::get<SearchRequest>(roundTrip(SearchRequest{ "", { { "service", "ssh" } } }));
    CHECK(q.collection.empty());
    CHECK(q.attributes.size() == 1);

    const auto h = std::get<HmacRequest>(roundTrip(HmacRequest{ someId(), view("data") }));
    CHECK(text(h.data) == "data");
    const auto d = std::get<DeriveRequest>(roundTrip(DeriveRequest{ someId(), view("info"), 64 }));
    CHECK(text(d.info) == "info");
    CHECK(d.length == 64);
}

TEST_CASE("Native replies round trip, success and every error")
{
    auto reply = [](Op op, const ReplyBody &body) {
        const ByteView bytes = keep(encoded(encodeReply(buffer(), op, 9, body)));
        auto decoded = decodeReply(bytes);
        REQUIRE(decoded);
        CHECK(decoded->header.type == static_cast<uint16_t>(op));
        CHECK(decoded->header.id == 9);
        CHECK_FALSE(decoded->status);
        return decoded->body;
    };
    const auto st = std::get<StatusReply>(
            reply(Op::Status, StatusReply{ false, { { 2, 0x83, "work card" }, { 3, 0, {} }, { 5, 0, {} } } }));
    CHECK_FALSE(st.locked);
    REQUIRE(st.custodies.size() == 3);
    CHECK(st.custodies[0].type == 2);
    CHECK(st.custodies[0].slot == 0x83);
    CHECK(st.custodies[0].label == "work card");
    CHECK(st.custodies[1].type == 3);
    CHECK(st.custodies[2].type == 5);
    CHECK(st.custodies[2].label.empty());
    CHECK(std::get<StoreReply>(reply(Op::Store, StoreReply{ someId() })).id == someId());
    ItemInfo item{ someId(), "login", "ssh key", { { "service", "ssh" } }, "text/plain", 10, 20 };
    const auto sr = std::get<SearchReply>(reply(Op::Search, SearchReply{ { item, item } }));
    REQUIRE(sr.items.size() == 2);
    CHECK(sr.items[1].label == "ssh key");
    CHECK(sr.items[1].modified == 20);
    CHECK(text(std::get<GetReply>(reply(Op::Get, GetReply{ view("hunter2") })).value) == "hunter2");
    HmacReply mac;
    mac.mac.fill(0x33);
    CHECK(std::get<HmacReply>(reply(Op::Hmac, mac)).mac == mac.mac);
    CHECK(text(std::get<DeriveReply>(reply(Op::Derive, DeriveReply{ view("k") })).key) == "k");
    CHECK(std::holds_alternative<EmptyReply>(reply(Op::Delete, EmptyReply{})));
    CHECK(std::holds_alternative<EmptyReply>(reply(Op::Lock, EmptyReply{})));

    for (uint8_t code = 1; code <= static_cast<uint8_t>(kLastErrc); ++code) {
        const Error e{ static_cast<Errc>(code), -1 };
        auto decoded = decodeReply(encoded(encodeError(buffer(), Op::Get, 1, e)));
        REQUIRE(decoded);
        REQUIRE(decoded->status);
        CHECK(decoded->status->code == e.code);
        CHECK(decoded->status->detail == -1);
    }
    CHECK(encodeReply(buffer(), Op::Get, 1, EmptyReply{}).error().code == Errc::Malformed); // not Get's body
}

TEST_CASE("Native bounds: value size, derive length, flags, ops, status, trailing and missing bytes")
{
    const Bytes max(kMaxValue, 1), over(kMaxValue + 1, 1);
    CHECK(encodeRequest(buffer(), 1, StoreRequest{ false, "c", "l", {}, "t", max }));
    CHECK(encodeRequest(buffer(), 1, StoreRequest{ false, "c", "l", {}, "t", over }).error().code == Errc::TooLarge);
    CHECK(encodeReply(buffer(), Op::Get, 1, GetReply{ over }).error().code == Errc::TooLarge);
    CHECK(encodeRequest(buffer(), 1, HmacRequest{ someId(), over }).error().code == Errc::TooLarge);
    CHECK_FALSE(encodeRequest(buffer(), 1, DeriveRequest{ someId(), {}, 0 }));
    CHECK_FALSE(encodeRequest(buffer(), 1, DeriveRequest{ someId(), {}, 65 }));
    CHECK_FALSE(encodeRequest(buffer(), 1, StoreRequest{ false, std::string(256, 'c'), "l", {}, "t", {} }));
    CHECK_FALSE(encodeReply(buffer(), Op::Derive, 1, DeriveReply{}));
    CHECK_FALSE(encodeRequest(std::span(g_buffer).first(10), 1, GetRequest{})); // buffer too small

    // A Store whose value length says kMaxValue + 1: refused by the decoder too.
    Bytes store = encoded(encodeRequest(buffer(), 1, StoreRequest{ false, "c", "l", {}, "t", max }));
    const size_t lengthAt = store.size() - kMaxValue - 4;
    store[lengthAt] = static_cast<uint8_t>((kMaxValue + 1) & 0xff);
    store[lengthAt + 1] = static_cast<uint8_t>((kMaxValue + 1) >> 8);
    store.push_back(1);
    CHECK(decodeRequest(store).error().code == Errc::Malformed);
    CHECK(decodeRequest(Bytes(kMaxMessage + 1)).error().code == Errc::TooLarge);

    const Bytes get = encoded(encodeRequest(buffer(), 1, GetRequest{ someId() }));
    checkTruncations(get, decodeRequest);
    Bytes longer = get;
    longer.push_back(0);
    CHECK(decodeRequest(longer).error().code == Errc::Malformed);
    Bytes flags = get;
    flags[2] = 1;
    CHECK(decodeRequest(flags).error().code == Errc::Malformed);
    for (int type : { 0, 9, 0x8004, 0x0100 }) {
        Bytes t = get;
        t[0] = static_cast<uint8_t>(type);
        t[1] = static_cast<uint8_t>(type >> 8);
        CHECK_FALSE(decodeRequest(t));
    }
    Bytes replace = encoded(encodeRequest(buffer(), 1, StoreRequest{}));
    replace[kHeaderSize] = 2;
    CHECK_FALSE(decodeRequest(replace));
    Bytes derive = encoded(encodeRequest(buffer(), 1, DeriveRequest{ someId(), {}, 1 }));
    derive.back() = 65;
    CHECK_FALSE(decodeRequest(derive));

    const Bytes ok = encoded(encodeReply(buffer(), Op::Get, 1, GetReply{ view("v") }));
    checkTruncations(ok, decodeReply);
    Bytes code = ok;
    code[kHeaderSize] = static_cast<uint8_t>(kLastErrc) + 1;
    CHECK_FALSE(decodeReply(code));
    Bytes detailOnOk = encoded(encodeReply(buffer(), Op::Delete, 1, EmptyReply{}));
    detailOnOk[kHeaderSize + 1] = 1;
    CHECK_FALSE(decodeReply(detailOnOk));
    Bytes errorWithBody = encoded(encodeError(buffer(), Op::Get, 1, { Errc::NotFound }));
    errorWithBody.push_back(0);
    CHECK_FALSE(decodeReply(errorWithBody));
    CHECK_FALSE(decodeReply(get)); // a request is not a reply
    CHECK_FALSE(decodeRequest(ok)); // and the other way round
}

TEST_CASE("Item, Update, Unlock (the Secret Service shim's ops): bytes, round trips, bounds")
{
    // Update of the label only: id, mask 1, then the label and nothing else.
    const Bytes label = encoded(encodeRequest(buffer(), 1, UpdateRequest{ someId(), kUpdateLabel, "new", {}, {}, {} }));
    CHECK(label == hex("0b00 0000 01000000 a0a1a2a3a4a5a6a7a8a9aaabacadaeaf 01 0300 6e6577"));
    CHECK(encoded(encodeRequest(buffer(), 2, UnlockRequest{})) == hex("0c00 0000 02000000"));
    CHECK(encoded(encodeRequest(buffer(), 3, ItemRequest{ someId() }))
          == hex("0a00 0000 03000000 a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"));

    roundTrip(UnlockRequest{});
    CHECK(std::get<ItemRequest>(roundTrip(ItemRequest{ someId() })).id == someId());
    const Bytes value(100, 0x5a);
    const auto all = std::get<UpdateRequest>(roundTrip(UpdateRequest{
            someId(), kUpdateLabel | kUpdateAttributes | kUpdateValue, "l", { { "a", "1" } }, "text/plain", value }));
    CHECK(all.label == "l");
    REQUIRE(all.attributes.size() == 1);
    CHECK(all.attributes[0].value == "1");
    CHECK(all.contentType == "text/plain");
    CHECK(copy(all.value) == value);
    const auto attrs = std::get<UpdateRequest>(roundTrip(UpdateRequest{ someId(), kUpdateAttributes, "", {}, "", {} }));
    CHECK(attrs.mask == kUpdateAttributes);
    CHECK(attrs.attributes.empty()); // all attributes removed
    const auto val = std::get<UpdateRequest>(roundTrip(UpdateRequest{ someId(), kUpdateValue, "", {}, "t", {} }));
    CHECK(val.value.empty());

    // The mask: at least one known bit, no other; the value within kMaxValue.
    CHECK_FALSE(encodeRequest(buffer(), 1, UpdateRequest{ someId(), 0, "", {}, "", {} }));
    CHECK_FALSE(encodeRequest(buffer(), 1, UpdateRequest{ someId(), 8, "", {}, "", {} }));
    CHECK(encodeRequest(buffer(), 1, UpdateRequest{ someId(), kUpdateValue, "", {}, "", Bytes(kMaxValue + 1) })
                  .error()
                  .code
          == Errc::TooLarge);
    for (int mask : { 0, 8, 0x81 }) {
        Bytes m = label;
        m[kHeaderSize + 16] = static_cast<uint8_t>(mask);
        CHECK_FALSE(decodeRequest(m));
    }
    checkTruncations(label, decodeRequest);
    Bytes longer = label;
    longer.push_back(0);
    CHECK_FALSE(decodeRequest(longer));
    Bytes unknown = label;
    unknown[0] = static_cast<uint8_t>(Op::CardGenerate) + 1; // the first type no op has
    CHECK(decodeRequest(unknown).error().code == Errc::Unsupported);

    // Replies: Item answers with one item, Update and Unlock with nothing.
    ItemInfo info{ someId(), "default", "ssh key", { { "service", "ssh" } }, "text/plain", 10, 20 };
    const ByteView itemBytes = keep(encoded(encodeReply(buffer(), Op::Item, 4, ItemReply{ info })));
    auto item = decodeReply(itemBytes);
    REQUIRE(item);
    const auto &got = std::get<ItemReply>(item->body).item;
    CHECK(got.id == someId());
    CHECK(got.collection == "default");
    CHECK(got.attributes.size() == 1);
    CHECK(got.modified == 20);
    checkTruncations(copy(itemBytes), decodeReply);
    for (Op op : { Op::Update, Op::Unlock }) {
        auto empty = decodeReply(encoded(encodeReply(buffer(), op, 1, EmptyReply{})));
        REQUIRE(empty);
        CHECK(std::holds_alternative<EmptyReply>(empty->body));
    }
    CHECK(encodeReply(buffer(), Op::Item, 1, EmptyReply{}).error().code == Errc::Malformed);
    CHECK(encodeReply(buffer(), Op::Update, 1, ItemReply{ info }).error().code == Errc::Malformed);
}

TEST_CASE("Ask (askpass, pinentry): request and reply bytes, round trips, bounds")
{
    const AskRequest ask{ AskKind::Secret, "t", "Enter passphrase for key:", "PIN:", "_OK", "No", "process 7" };
    const auto r = std::get<AskRequest>(roundTrip(ask));
    CHECK(r.kind == AskKind::Secret);
    CHECK(r.title == "t");
    CHECK(r.description == "Enter passphrase for key:");
    CHECK(r.prompt == "PIN:");
    CHECK(r.ok == "_OK");
    CHECK(r.cancel == "No");
    CHECK(r.reported == "process 7");
    CHECK(encoded(encodeRequest(buffer(), 1, AskRequest{ AskKind::Confirm, {}, "d", {}, {}, {}, {} }))
          == hex("0d00 0000 01000000 04 00 0100 64 00 00 00 00"));
    roundTrip(AskRequest{ AskKind::Message, {}, std::string(kMaxAskText, 'd'), {}, {}, {}, {} });
    CHECK_FALSE(encodeRequest(buffer(), 1,
                              AskRequest{ AskKind::Message, {}, std::string(kMaxAskText + 1, 'd'), {}, {}, {}, {} }));
    CHECK_FALSE(encodeRequest(buffer(), 1, AskRequest{ static_cast<AskKind>(0), {}, {}, {}, {}, {}, {} }));
    CHECK_FALSE(encodeRequest(buffer(), 1, AskRequest{ static_cast<AskKind>(6), {}, {}, {}, {}, {}, {} }));
    Bytes kind = encoded(encodeRequest(buffer(), 1, AskRequest{ AskKind::Text, {}, {}, {}, {}, {}, {} }));
    checkTruncations(kind, decodeRequest);
    kind[kHeaderSize] = 6;
    CHECK_FALSE(decodeRequest(kind));

    auto reply = [](const AskReply &a) {
        const ByteView bytes = keep(encoded(encodeReply(buffer(), Op::Ask, 3, a)));
        auto d = decodeReply(bytes);
        REQUIRE(d);
        return std::get<AskReply>(d->body);
    };
    const auto yes = reply(AskReply{ true, view("secret") });
    CHECK(yes.yes);
    CHECK(text(yes.value) == "secret");
    CHECK(reply(AskReply{ true, {} }).yes); // a confirmation: yes, no bytes
    CHECK_FALSE(reply(AskReply{ false, {} }).yes);
    CHECK(reply(AskReply{ true, Bytes(kMaxAskAnswer, 'x') }).value.size() == kMaxAskAnswer);
    CHECK_FALSE(encodeReply(buffer(), Op::Ask, 1, AskReply{ true, Bytes(kMaxAskAnswer + 1, 'x') }));
    CHECK_FALSE(encodeReply(buffer(), Op::Ask, 1, AskReply{ false, view("x") })); // no bytes with a no
    Bytes no = encoded(encodeReply(buffer(), Op::Ask, 1, AskReply{ true, view("x") }));
    no[kHeaderSize + 5] = 0; // yes -> no, with the byte still there
    CHECK_FALSE(decodeReply(no));
}

TEST_CASE("Forward carries the peer's parent and grandparent; the Ask prompt and its answer")
{
    const Bytes request = encoded(encodeRequest(buffer(), 5, StatusRequest{}));
    const Bytes owner = { 'e', 'x', 'e', ':', '/', 'b' };
    Forward f{ 1, { owner, "/b", 1, 1000, 0, { "/usr/bin/ssh-add", "ssh-add" }, { "", "gpg-agent" } }, request };
    const Bytes forward = encoded(encodeForward(buffer(), f)); // the decoded views point into it
    auto d = decodeForward(forward);
    REQUIRE(d);
    CHECK(d->peer.parent.exe == "/usr/bin/ssh-add");
    CHECK(d->peer.parent.name == "ssh-add");
    CHECK(d->peer.grandparent.exe.empty());
    CHECK(d->peer.grandparent.name == "gpg-agent");
    // The largest peer still fits a Forward with the largest client message.
    const std::string maxExe(kMaxExe, 'x'), maxName(kMaxProcessName, 'n');
    const Bytes maxOwner(255, 'o'), maxMessage(kMaxMessage, 0);
    Forward biggest{ 1, { maxOwner, maxExe, 0, 0, 0, { maxExe, maxName }, { maxExe, maxName } }, maxMessage };
    CHECK(decodeForward(encoded(encodeForward(buffer(), biggest))));
    Forward bad = f;
    const std::string longName(kMaxProcessName + 1, 'n');
    bad.peer.parent.name = longName;
    CHECK_FALSE(encodeForward(buffer(), bad));

    const AskPrompt ask{ "/usr/bin/bsecret-askpass",
                         "/usr/bin/ssh-add",
                         "ssh-add",
                         "/usr/bin/bash",
                         "bash",
                         "",
                         AskKind::NewSecret,
                         "title",
                         "Enter a passphrase",
                         "Passphrase:",
                         "Take it",
                         "No" };
    const Bytes wire = encoded(encodePrompt(buffer(), 9, ask));
    auto p = decodePrompt(wire);
    REQUIRE(p);
    const auto &a = std::get<AskPrompt>(p->prompt);
    CHECK(p->header.type == kAskPrompt);
    CHECK(a.exe == "/usr/bin/bsecret-askpass");
    CHECK(a.requester == "/usr/bin/ssh-add");
    CHECK(a.starter == "/usr/bin/bash");
    CHECK(a.starterName == "bash");
    CHECK(a.kind == AskKind::NewSecret);
    CHECK(a.ok == "Take it");
    checkTruncations(wire, decodePrompt);
    AskPrompt noExe = ask;
    noExe.exe = {};
    CHECK_FALSE(encodePrompt(buffer(), 9, noExe));

    // An Ask is answered like an unlock, with 0..kMaxAskAnswer bytes; the other prompts keep 1..kMaxPin.
    for (size_t n : { size_t{ 0 }, size_t{ 1 }, kMaxPin + 1, kMaxAskAnswer }) {
        const Bytes pin(n, 'p');
        const Bytes bytes = encoded(encodeAnswer(buffer(), kAskPrompt, 9, UnlockAnswer{ false, pin }));
        auto answer = decodeAnswer(bytes);
        REQUIRE(answer);
        CHECK(std::get<UnlockAnswer>(answer->answer).pin.size() == n);
    }
    CHECK_FALSE(encodeAnswer(buffer(), kAskPrompt, 9, UnlockAnswer{ false, Bytes(kMaxAskAnswer + 1, 'p') }));
    CHECK_FALSE(encodeAnswer(buffer(), kUnlockPrompt, 9, UnlockAnswer{ false, {} }));
    CHECK_FALSE(encodeAnswer(buffer(), kUnlockPrompt, 9, UnlockAnswer{ false, Bytes(kMaxPin + 1, 'p') }));
    CHECK_FALSE(encodeAnswer(buffer(), kAskPrompt, 9, Consent::AllowOnce)); // not a Consent
}

TEST_CASE("Counts beyond the message are refused before anything is allocated")
{
    // A Search with attribute count 0xffff and no attributes.
    Bytes search = encoded(encodeRequest(buffer(), 1, SearchRequest{}));
    search[search.size() - 2] = 0xff;
    search[search.size() - 1] = 0xff;
    CHECK_FALSE(decodeRequest(search));
    Bytes items = encoded(encodeReply(buffer(), Op::Search, 1, SearchReply{}));
    items[items.size() - 2] = 0xff;
    items[items.size() - 1] = 0xff;
    CHECK_FALSE(decodeReply(items));
}

TEST_CASE("Broker <-> core: Forward carries the peer and the client message, Back the reply")
{
    const Bytes request = encoded(encodeRequest(buffer(), 5, GetRequest{ someId() }));
    const Bytes owner = { 'e', 'x', 'e', ':', '/', 'b' };
    Forward f{ 42, { owner, "/b", 1234, 1000, 0x1122334455667788 }, request };
    const Bytes wire = encoded(encodeForward(buffer(), f));
    CHECK(ByteView(wire).first(kHeaderSize).size() == kHeaderSize);
    CHECK(copy(ByteView(wire).first(kHeaderSize)) == hex("0001 0000 2a000000"));
    auto d = decodeForward(wire);
    REQUIRE(d);
    CHECK(d->conn == 42);
    CHECK(copy(d->peer.owner) == owner);
    CHECK(d->peer.exe == "/b");
    CHECK(d->peer.pid == 1234);
    CHECK(d->peer.uid == 1000);
    CHECK(d->peer.cgroupId == 0x1122334455667788);
    CHECK(copy(d->message) == request);
    auto inner = decodeRequest(d->message);
    REQUIRE(inner);
    CHECK(std::get<GetRequest>(inner->request).id == someId());
    // The client message is the rest of the packet (SOCK_SEQPACKET keeps the boundary), so a Forward cut
    // inside it still decodes; the core's decodeRequest of the inner message refuses it then.
    for (size_t n = 0; n < wire.size(); ++n) {
        auto cut = decodeForward(ByteView(wire).first(n));
        CHECK((!cut || !decodeRequest(cut->message)));
    }

    Forward bad = f;
    bad.peer.owner = {};
    CHECK_FALSE(encodeForward(buffer(), bad));
    const Bytes longOwner(256, 'o');
    bad.peer.owner = longOwner;
    CHECK_FALSE(encodeForward(buffer(), bad));
    const std::string longExe(kMaxExe + 1, 'x');
    bad = f;
    bad.peer.exe = longExe;
    CHECK_FALSE(encodeForward(buffer(), bad));
    bad = f;
    bad.message = {};
    CHECK_FALSE(encodeForward(buffer(), bad));
    const std::string maxExe(kMaxExe, 'x');
    const Bytes maxMessage(kMaxMessage, 0);
    const Bytes maxOwner(255, 'o');
    Forward biggest{ 1, { maxOwner, maxExe, 0, 0, 0 }, maxMessage };
    CHECK(decodeForward(encoded(encodeForward(buffer(), biggest))));

    const Bytes reply = encoded(encodeReply(buffer(), Op::Get, 5, GetReply{ view("v") }));
    const Bytes back = encoded(encodeBack(buffer(), { 42, reply }));
    auto b = decodeBack(back);
    REQUIRE(b);
    CHECK(b->conn == 42);
    CHECK(copy(b->message) == reply);
    CHECK_FALSE(decodeBack(wire)); // a Forward is not a Back
    CHECK_FALSE(decodeForward(back));
    CHECK_FALSE(encodeBack(buffer(), { 1, {} }));
    CHECK(decodeBack(Bytes(kHeaderSize + kMaxMessage + 1)).error().code == Errc::TooLarge);
}

TEST_CASE("Prompt channel: prompts and answers round trip; bounds")
{
    auto prompt = [](const Prompt &p) {
        const ByteView bytes = keep(encoded(encodePrompt(buffer(), 3, p)));
        auto d = decodePrompt(bytes);
        REQUIRE(d);
        CHECK(d->header.id == 3);
        CHECK(encoded(encodePrompt(buffer(), 3, d->prompt)) == copy(bytes));
        return d->prompt;
    };
    const auto u = std::get<UnlockPrompt>(prompt(UnlockPrompt{ 1, "main card", 5 }));
    CHECK(u.custody == 1);
    CHECK(u.label == "main card");
    CHECK(u.tries == 5);
    CHECK(std::get<UnlockPrompt>(prompt(UnlockPrompt{ 3, "", kTriesUnknown })).tries == kTriesUnknown);
    const auto c = std::get<ConsentPrompt>(prompt(ConsentPrompt{ "/usr/bin/ksshaskpass", "key", 4 }));
    CHECK(c.exe == "/usr/bin/ksshaskpass");
    CHECK(c.op == 4);
    CHECK_FALSE(std::get<StateNote>(prompt(StateNote{ false })).locked);

    const Bytes pinAnswer = encoded(encodeAnswer(buffer(), kUnlockPrompt, 3, UnlockAnswer{ false, view("123456") }));
    CHECK(pinAnswer == hex("0082 0000 03000000 00 00000000 01 06 313233343536"));
    auto a = decodeAnswer(pinAnswer);
    REQUIRE(a);
    CHECK(a->header.type == kUnlockPrompt);
    CHECK_FALSE(std::get<UnlockAnswer>(a->answer).cancelled);
    CHECK(text(std::get<UnlockAnswer>(a->answer).pin) == "123456");
    checkTruncations(pinAnswer, decodeAnswer);
    auto cancel = decodeAnswer(encoded(encodeAnswer(buffer(), kUnlockPrompt, 3, UnlockAnswer{})));
    REQUIRE(cancel);
    CHECK(std::get<UnlockAnswer>(cancel->answer).cancelled);
    for (Consent v : { Consent::Deny, Consent::AllowOnce, Consent::AllowUntilLock }) {
        auto d = decodeAnswer(encoded(encodeAnswer(buffer(), kConsentPrompt, 4, v)));
        REQUIRE(d);
        CHECK(d->header.type == kConsentPrompt);
        CHECK(std::get<Consent>(d->answer) == v);
    }
    auto err = decodeAnswer(encoded(encodeAnswerError(buffer(), kConsentPrompt, 4, { Errc::Policy })));
    REQUIRE(err);
    REQUIRE(err->status);
    CHECK(std::get<Consent>(err->answer) == Consent::Deny);

    const std::string longPin(kMaxPin + 1, '1');
    CHECK_FALSE(encodeAnswer(buffer(), kUnlockPrompt, 3, UnlockAnswer{ false, view(longPin) }));
    CHECK_FALSE(encodeAnswer(buffer(), kUnlockPrompt, 3, UnlockAnswer{ false, {} }));
    CHECK_FALSE(encodeAnswerError(buffer(), kStateNote, 1, { Errc::Policy })); // a note has no answer
    CHECK_FALSE(encodeAnswerError(buffer(), kConsentPrompt | kReplyBit, 1, { Errc::Policy })); // nor has an answer
    CHECK(encodeAnswerError(buffer(), 0x02FF, 1, { Errc::Unsupported })); // a prompt of a newer core
    CHECK_FALSE(encodeAnswer(buffer(), kConsentPrompt, 4, static_cast<Consent>(4)));
    CHECK_FALSE(
            encodeAnswer(buffer(), kConfirmEnrolPrompt, 4, Consent::AllowAlways)); // "always" is the Consent prompt's
    CHECK_FALSE(encodePrompt(buffer(), 1, UnlockPrompt{ 1, "", -2 }));
    Bytes consent = encoded(encodeAnswer(buffer(), kConsentPrompt, 4, Consent::AllowOnce));
    consent.back() = 4;
    CHECK_FALSE(decodeAnswer(consent));
    Bytes enrolAlways = encoded(encodeAnswer(buffer(), kConfirmEnrolPrompt, 4, Consent::AllowOnce));
    enrolAlways.back() = 3;
    CHECK_FALSE(decodeAnswer(enrolAlways));
    Bytes tries = encoded(encodePrompt(buffer(), 1, UnlockPrompt{ 1, "", 0 }));
    tries[tries.size() - 2] = 0xfe; // -2
    tries[tries.size() - 1] = 0xff;
    CHECK_FALSE(decodePrompt(tries));
    Bytes state = encoded(encodePrompt(buffer(), 1, StateNote{}));
    state.back() = 2;
    CHECK_FALSE(decodePrompt(state));
    CHECK_FALSE(decodePrompt(pinAnswer)); // an answer is not a prompt
    CHECK_FALSE(decodeAnswer(encoded(encodePrompt(buffer(), 1, StateNote{}))));
}

TEST_CASE("Enrol: the wanted recipients round trip; count, type and label bounds")
{
    const EnrolRequest want{
        { { kCustodyPiv, 0x82, "main card" }, { kCustodyRecovery, 0, {} }, { kCustodyPassphrase, 0, {} } }
    };
    const auto e = std::get<EnrolRequest>(roundTrip(want));
    REQUIRE(e.recipients.size() == 3);
    CHECK(e.recipients[0].type == kCustodyPiv);
    CHECK(e.recipients[0].slot == 0x82);
    CHECK(e.recipients[0].label == "main card");
    CHECK(e.recipients[1].type == kCustodyRecovery);
    CHECK(e.recipients[2].type == kCustodyPassphrase);
    CHECK(encoded(encodeRequest(buffer(), 1, EnrolRequest{ { { kCustodyTpm, 0, {} } } }))
          == hex("0900 0000 01000000 01 0300"));
    CHECK(encodeReply(buffer(), Op::Enrol, 1, EmptyReply{}));

    CHECK_FALSE(encodeRequest(buffer(), 1, EnrolRequest{}));
    CHECK_FALSE(
            encodeRequest(buffer(), 1, EnrolRequest{ std::vector<WantedRecipient>(17, { kCustodyRecovery, 0, {} }) }));
    CHECK_FALSE(encodeRequest(buffer(), 1, EnrolRequest{ { { 1, 0x82, {} } } })); // type 1 (P-256) is retired
    CHECK_FALSE(decodeRequest(hex("0900 0000 01000000 01 0100 82 00")));
    const std::string longLabel(kMaxCustodyLabel + 1, 'l');
    CHECK_FALSE(encodeRequest(buffer(), 1, EnrolRequest{ { { kCustodyPiv, 0x82, longLabel } } }));
    Bytes count = hex("0900 0000 01000000 00");
    CHECK_FALSE(decodeRequest(count));
    Bytes unknown = hex("0900 0000 01000000 01 0700");
    CHECK_FALSE(decodeRequest(unknown));
    checkTruncations(encoded(encodeRequest(buffer(), 1, want)), decodeRequest);
}

TEST_CASE("Enrolment prompts and their answers; an answer must fit its prompt")
{
    auto prompt = [](const Prompt &p) {
        const ByteView bytes = keep(encoded(encodePrompt(buffer(), 5, p)));
        auto d = decodePrompt(bytes);
        REQUIRE(d);
        CHECK(d->header.type == typeOf(p));
        CHECK(encoded(encodePrompt(buffer(), 5, d->prompt)) == copy(bytes));
        return d->prompt;
    };
    const auto c = std::get<ConfirmEnrolPrompt>(
            prompt(ConfirmEnrolPrompt{ "/usr/bin/bsecret", { { 1, "card" }, { 5, "" } } }));
    CHECK(c.exe == "/usr/bin/bsecret");
    REQUIRE(c.items.size() == 2);
    CHECK(c.items[0].custody == 1);
    CHECK(c.items[0].label == "card");
    CHECK(std::get<NewSecretPrompt>(prompt(NewSecretPrompt{ 4 })).custody == 4);
    const auto sh = std::get<ShowSecretPrompt>(prompt(ShowSecretPrompt{ 5, "AAAQ-EAYE-AUDA-OCAJ-BIFQ-YDIO-B4" }));
    CHECK(sh.text == "AAAQ-EAYE-AUDA-OCAJ-BIFQ-YDIO-B4");
    CHECK_FALSE(encodePrompt(buffer(), 1, ConfirmEnrolPrompt{ "x", {} }));

    CHECK(takesSecret(kUnlockPrompt));
    CHECK(takesSecret(kNewSecretPrompt));
    CHECK_FALSE(takesSecret(kConfirmEnrolPrompt));
    CHECK_FALSE(takesSecret(kShowSecretPrompt));
    auto secret = decodeAnswer(
            keep(encoded(encodeAnswer(buffer(), kNewSecretPrompt, 6, UnlockAnswer{ false, view("pass") }))));
    REQUIRE(secret);
    CHECK(secret->header.type == kNewSecretPrompt);
    CHECK(text(std::get<UnlockAnswer>(secret->answer).pin) == "pass");
    for (uint16_t type : { kConfirmEnrolPrompt, kShowSecretPrompt }) {
        auto yes = decodeAnswer(encoded(encodeAnswer(buffer(), type, 6, Consent::AllowOnce)));
        REQUIRE(yes);
        CHECK(yes->header.type == type);
        CHECK(std::get<Consent>(yes->answer) == Consent::AllowOnce);
    }
    CHECK_FALSE(encodeAnswer(buffer(), kNewSecretPrompt, 1, Consent::AllowOnce)); // a secret is due
    CHECK_FALSE(encodeAnswer(buffer(), kShowSecretPrompt, 1, UnlockAnswer{})); // a yes/no is due
    CHECK_FALSE(encodeAnswer(buffer(), kStateNote, 1, Consent::AllowOnce));
}

TEST_CASE("SSH agent ops (the broker's agent socket): bytes, round trips, bounds")
{
    SshSignRequest sign;
    sign.key = view("k");
    sign.data = view("d");
    sign.flags = 2;
    sign.hostKey = view("h");
    sign.sessionId = view("s");
    sign.bindSignature = view("g");
    sign.destination = "x";
    sign.knownHosts = { "n" };
    const Bytes bytes = encoded(encodeRequest(buffer(), 1, sign));
    CHECK(bytes == hex("0f00 0000 01000000 0100 6b 0100 64 02000000 0100 68 01 73 0100 67 01 78 01 0100 6e"));
    checkTruncations(bytes, decodeRequest);
    const auto back = std::get<SshSignRequest>(roundTrip(sign));
    CHECK(text(back.key) == "k");
    CHECK(back.flags == 2);
    CHECK(back.destination == "x");
    REQUIRE(back.knownHosts.size() == 1);
    CHECK(back.knownHosts[0] == "n");
    CHECK(encoded(encodeRequest(buffer(), 1, SshIdentitiesRequest{})) == hex("0e00 0000 01000000"));
    CHECK(std::holds_alternative<SshIdentitiesRequest>(roundTrip(SshIdentitiesRequest{})));

    // Every bound, on both sides.
    const Bytes big(kMaxSshBlob + 1, 'x'), bigData(kMaxSshData + 1, 'x'), bigId(kMaxSshSessionId + 1, 'x');
    const std::string bigField(kMaxKnownHostsField + 1, 'x');
    for (int which = 0; which < 6; ++which) {
        SshSignRequest r = sign;
        if (which == 0)
            r.key = big;
        else if (which == 1)
            r.data = bigData;
        else if (which == 2)
            r.hostKey = big;
        else if (which == 3)
            r.sessionId = bigId;
        else if (which == 4)
            r.knownHosts = std::vector<std::string_view>(kMaxKnownHosts + 1, "n");
        else
            r.knownHosts = { bigField };
        CHECK_FALSE(encodeRequest(buffer(), 1, r));
    }
    SshSignRequest most = sign; // requests are views: the bytes live here
    const Bytes mostKey(kMaxSshBlob, 'k'), mostData(kMaxSshData, 'd'), mostId(kMaxSshSessionId, 's');
    most.key = mostKey;
    most.data = mostData;
    most.sessionId = mostId;
    most.knownHosts = std::vector<std::string_view>(kMaxKnownHosts, std::string_view(bigField).substr(1));
    roundTrip(most);
    Bytes overCount = bytes; // the known_hosts count, raised over the limit
    overCount[overCount.size() - 4] = kMaxKnownHosts + 1;
    CHECK_FALSE(decodeRequest(overCount));

    // Replies.
    const Bytes blob = hex("00000013 65636473612d736861322d6e69737470333834");
    SshIdentitiesReply keys{ { { blob, "PIV AUTH" } } };
    const ByteView keyBytes = keep(encoded(encodeReply(buffer(), Op::SshIdentities, 2, keys)));
    auto decodedKeys = decodeReply(keyBytes);
    REQUIRE(decodedKeys);
    const auto &got = std::get<SshIdentitiesReply>(decodedKeys->body);
    REQUIRE(got.keys.size() == 1);
    CHECK(copy(got.keys[0].blob) == blob);
    CHECK(got.keys[0].comment == "PIV AUTH");
    CHECK(encodeReply(buffer(), Op::SshIdentities, 2, SshIdentitiesReply{}));
    CHECK_FALSE(encodeReply(buffer(), Op::SshIdentities, 2,
                            SshIdentitiesReply{ std::vector<SshKey>(kMaxSshKeys + 1, { blob, "x" }) }));
    const ByteView sigBytes = keep(encoded(encodeReply(buffer(), Op::SshSign, 3, SshSignReply{ view("sig") })));
    auto decodedSig = decodeReply(sigBytes);
    REQUIRE(decodedSig);
    CHECK(text(std::get<SshSignReply>(decodedSig->body).signature) == "sig");
    CHECK_FALSE(encodeReply(buffer(), Op::SshSign, 3, SshSignReply{ big }));
    CHECK_FALSE(encodeReply(buffer(), Op::SshSign, 3, EmptyReply{})); // the body must be the op's
}

TEST_CASE("SSH sign prompt and its answer: consent and PIN, bounds")
{
    const SshSignPrompt p{ "/usr/bin/ssh", "/usr/bin/bash", "bash", "bogdan", "blade",
                           "SHA256:abc",   "PIV AUTH",      true,   4,        true };
    const ByteView bytes = keep(encoded(encodePrompt(buffer(), 5, p)));
    auto decoded = decodePrompt(bytes);
    REQUIRE(decoded);
    CHECK(decoded->header.type == kSshSignPrompt);
    const auto &q = std::get<SshSignPrompt>(decoded->prompt);
    CHECK(q.exe == "/usr/bin/ssh");
    CHECK(q.starterName == "bash");
    CHECK(q.user == "bogdan");
    CHECK(q.host == "blade");
    CHECK(q.fingerprint == "SHA256:abc");
    CHECK(q.key == "PIV AUTH");
    CHECK(q.askPin);
    CHECK(q.tries == 4);
    CHECK(q.untilLock);
    checkTruncations(copy(bytes), decodePrompt);
    SshSignPrompt noFingerprint = p;
    noFingerprint.fingerprint = "";
    CHECK_FALSE(encodePrompt(buffer(), 5, noFingerprint));
    SshSignPrompt badTries = p;
    badTries.tries = -2;
    CHECK_FALSE(encodePrompt(buffer(), 5, badTries));
    CHECK_FALSE(takesSecret(kSshSignPrompt));

    const ByteView answer = keep(
            encoded(encodeAnswer(buffer(), kSshSignPrompt, 5, SshAnswer{ Consent::AllowUntilLock, view("123456") })));
    auto a = decodeAnswer(answer);
    REQUIRE(a);
    const auto &ssh = std::get<SshAnswer>(a->answer);
    CHECK(ssh.consent == Consent::AllowUntilLock);
    CHECK(text(ssh.pin) == "123456");
    CHECK(encodeAnswer(buffer(), kSshSignPrompt, 5, SshAnswer{ Consent::AllowOnce, {} })); // the PIN kept
    CHECK_FALSE(encodeAnswer(buffer(), kSshSignPrompt, 5, SshAnswer{ Consent::Deny, view("123456") }));
    CHECK_FALSE(encodeAnswer(buffer(), kSshSignPrompt, 5, SshAnswer{ Consent::AllowOnce, Bytes(kMaxPin + 1, '1') }));
    CHECK_FALSE(encodeAnswer(buffer(), kSshSignPrompt, 5, Consent::AllowOnce)); // the answer must fit the prompt
    CHECK_FALSE(encodeAnswer(buffer(), kConsentPrompt, 5, SshAnswer{ Consent::AllowOnce, {} }));
    Bytes denyWithPin = encoded(encodeAnswer(buffer(), kSshSignPrompt, 5, SshAnswer{ Consent::AllowOnce, view("1") }));
    denyWithPin[kHeaderSize + 5] = 0; // the consent byte after the status: Deny, still with a PIN
    CHECK_FALSE(decodeAnswer(denyWithPin));
    auto refused = decodeAnswer(keep(encoded(encodeAnswerError(buffer(), kSshSignPrompt, 5, { Errc::Policy }))));
    REQUIRE(refused);
    CHECK(std::get<SshAnswer>(refused->answer).consent == Consent::Deny);
}

TEST_CASE("Single sign-on: Sso op, Status flag, the peer's inode and check, Launch, ConfirmSso, always")
{
    // Sso: type 16, on u8; Status ends with sso u8.
    CHECK(encoded(encodeRequest(buffer(), 1, SsoRequest{ true })) == hex("1000 0000 01000000 01"));
    CHECK(std::get<SsoRequest>(roundTrip(SsoRequest{ false })).on == false);
    Bytes on = encoded(encodeRequest(buffer(), 1, SsoRequest{ true }));
    on.back() = 2;
    CHECK(decodeRequest(on).error().code == Errc::Malformed);
    checkTruncations(encoded(encodeRequest(buffer(), 1, SsoRequest{ true })), decodeRequest);
    CHECK(encoded(encodeReply(buffer(), Op::Sso, 1, EmptyReply{})) == hex("1080 0000 01000000 00 00000000"));
    CHECK_FALSE(encodeReply(buffer(), Op::Sso, 1, StatusReply{}));
    const Bytes status = encoded(encodeReply(buffer(), Op::Status, 1, StatusReply{ false, { { 4, 0, {} } }, true }));
    CHECK(status == hex("0180 0000 01000000 00 00000000 00 01 0400 00 00 01 00"));
    auto s = decodeReply(status);
    REQUIRE(s);
    CHECK(std::get<StatusReply>(s->body).sso);
    Bytes badStatus = status;
    badStatus[badStatus.size() - 2] = 2;
    CHECK_FALSE(decodeReply(badStatus));

    // Forward: inode u64 and the check u8 after the cgroup id.
    const Bytes request = encoded(encodeRequest(buffer(), 5, GetRequest{ someId() }));
    const Bytes owner = { 'e', 'x', 'e', ':', '/', 'b' };
    Forward f{ 1, { owner, "/b", 1, 2, 3, {}, {}, 0x0102030405060708, identity::Clean::Traced }, request };
    const Bytes wire = encoded(encodeForward(buffer(), f));
    CHECK(copy(ByteView(wire).subspan(kHeaderSize + 1 + 6 + 2 + 2 + 4 + 4 + 8, 9)) == hex("0807060504030201 03"));
    auto d = decodeForward(wire);
    REQUIRE(d);
    CHECK(d->peer.inode == 0x0102030405060708);
    CHECK(d->peer.sso == identity::Clean::Traced);
    CHECK(decodeForward(encoded(encodeForward(buffer(), { 1, { owner, "/b" }, request })))->peer.sso
          == identity::Clean::NotChecked);
    Bytes badCheck = wire;
    badCheck[kHeaderSize + 1 + 6 + 2 + 2 + 4 + 4 + 8 + 8] = static_cast<uint8_t>(identity::kLastClean) + 1;
    CHECK_FALSE(decodeForward(badCheck));
    f.peer.sso = static_cast<identity::Clean>(static_cast<uint8_t>(identity::kLastClean) + 1);
    CHECK_FALSE(encodeForward(buffer(), f));
    for (identity::Clean c : { identity::Clean::Yes, identity::Clean::NotChecked, identity::Clean::Mapping,
                               identity::Clean::Traced, identity::Clean::Yama, identity::Clean::Unreadable })
        CHECK(identity::cleanName(c) != "?");

    // The Consent prompt's "always" flag, and its answer 3.
    const Bytes consent = encoded(encodePrompt(buffer(), 2, ConsentPrompt{ "/a", "l", 4, true }));
    CHECK(consent == hex("0102 0000 02000000 0200 2f61 0100 6c 04 01"));
    auto c = decodePrompt(consent);
    REQUIRE(c);
    CHECK(std::get<ConsentPrompt>(c->prompt).always);
    Bytes badAlways = consent;
    badAlways.back() = 2;
    CHECK_FALSE(decodePrompt(badAlways));
    auto a = decodeAnswer(encoded(encodeAnswer(buffer(), kConsentPrompt, 2, Consent::AllowAlways)));
    REQUIRE(a);
    CHECK(std::get<Consent>(a->answer) == Consent::AllowAlways);

    // Launch: inode u64 -> the program, str16 (empty: none); nothing drawn.
    const Bytes query = encoded(encodePrompt(buffer(), 9, LaunchQuery{ 0x1122 }));
    CHECK(query == hex("0802 0000 09000000 2211000000000000"));
    auto q = decodePrompt(query);
    REQUIRE(q);
    CHECK(std::get<LaunchQuery>(q->prompt).inode == 0x1122);
    checkTruncations(query, decodePrompt);
    const Bytes answer = encoded(encodeAnswer(buffer(), kLaunchQuery, 9, LaunchAnswer{ "/usr/bin/balsa" }));
    Bytes expected = hex("0882 0000 09000000 00 00000000 0e00");
    for (char ch : std::string_view("/usr/bin/balsa"))
        expected.push_back(static_cast<uint8_t>(ch));
    CHECK(answer == expected);
    auto la = decodeAnswer(answer);
    REQUIRE(la);
    CHECK(std::get<LaunchAnswer>(la->answer).program == "/usr/bin/balsa");
    checkTruncations(answer, decodeAnswer);
    CHECK(std::get<LaunchAnswer>(decodeAnswer(encoded(encodeAnswer(buffer(), kLaunchQuery, 9, LaunchAnswer{})))->answer)
                  .program.empty());
    const std::string tooLong(kMaxProgram + 1, 'p');
    CHECK_FALSE(encodeAnswer(buffer(), kLaunchQuery, 9, LaunchAnswer{ tooLong }));
    Bytes longAnswer = hex("0882 0000 09000000 00 00000000 0110");
    longAnswer.resize(longAnswer.size() + kMaxProgram + 1, 'p');
    CHECK_FALSE(decodeAnswer(longAnswer));
    CHECK_FALSE(encodeAnswer(buffer(), kLaunchQuery, 9, Consent::AllowOnce)); // a Launch takes a LaunchAnswer
    CHECK_FALSE(encodeAnswer(buffer(), kConsentPrompt, 9, LaunchAnswer{ "/x" }));
    auto refused = decodeAnswer(encoded(encodeAnswerError(buffer(), kLaunchQuery, 9, { Errc::Policy })));
    REQUIRE(refused);
    CHECK(refused->status);
    CHECK(std::get<LaunchAnswer>(refused->answer).program.empty());

    // ConfirmSso: exe str16, answered with a Consent up to "until lock" (anything but Deny = yes).
    const Bytes confirm = encoded(encodePrompt(buffer(), 4, ConfirmSsoPrompt{ "/usr/bin/bsecret" }));
    auto cs = decodePrompt(confirm);
    REQUIRE(cs);
    CHECK(std::get<ConfirmSsoPrompt>(cs->prompt).exe == "/usr/bin/bsecret");
    checkTruncations(confirm, decodePrompt);
    CHECK(decodeAnswer(encoded(encodeAnswer(buffer(), kConfirmSsoPrompt, 4, Consent::AllowOnce))));
    CHECK_FALSE(encodeAnswer(buffer(), kConfirmSsoPrompt, 4, Consent::AllowAlways));
}

namespace {

ManagerPutRequest putRequest(const SecretId &id, uint8_t mask, std::string_view owner = {},
                             std::string_view collection = {}, std::string_view label = {})
{
    ManagerPutRequest r;
    r.id = id;
    r.mask = mask;
    r.owner = owner;
    r.collection = collection;
    r.label = label;
    return r;
}

} // namespace

TEST_CASE("Manager ops (handoff 10): bytes, round trips, the put mask, change bounds, the list's items and sizes")
{
    // ManagerList: from u32; its reply epoch, total, next, then items with owner and policy.
    CHECK(encoded(encodeRequest(buffer(), 1, ManagerListRequest{ 0x0102 })) == hex("1100 0000 01000000 02010000"));
    CHECK(std::get<ManagerListRequest>(roundTrip(ManagerListRequest{ 300 })).from == 300);
    const ManagerItem item{ "exe:/b", someId(), "g", "L", { { "n", "v" } }, "t", 1, 2, 1 };
    const Bytes list = encoded(encodeReply(buffer(), Op::ManagerList, 1, ManagerListReply{ 9, 4, 3, { item } }));
    CHECK(list
          == hex("1180 0000 01000000 00 00000000 0900000000000000 04000000 03000000 0100"
                 "06 6578653a2f62 a0a1a2a3a4a5a6a7a8a9aaabacadaeaf 01 67 0100 4c 0100 01 6e 0100 76 01 74"
                 "0100000000000000 0200000000000000 01000000"));
    CHECK(list.size() == kManagerListOverhead + encodedSize(item));
    CHECK(encodedSize(item) == 1 + 6 + 16 + metadataSize("g", "L", { { "n", "v" } }, "t") + 8 + 8 + 4);
    CHECK(metadataSize("g", "L", { { "n", "v" } }, "t") == 2 + 3 + 2 + 5 + 2);
    auto l = decodeReply(list);
    REQUIRE(l);
    const auto &lr = std::get<ManagerListReply>(l->body);
    CHECK(lr.epoch == 9);
    CHECK(lr.total == 4);
    CHECK(lr.next == 3);
    REQUIRE(lr.items.size() == 1);
    CHECK(lr.items[0].owner == "exe:/b");
    CHECK(lr.items[0].policy == 1);
    CHECK(lr.items[0].attributes[0].value == "v");
    checkTruncations(list, decodeReply);
    CHECK_FALSE(encodeReply(buffer(), Op::ManagerList, 1, ManagerListReply{ 0, 2, 3, {} })); // next beyond total
    CHECK_FALSE(encodeReply(buffer(), Op::ManagerList, 1, ManagerListReply{ 0, 1, 1, { ManagerItem{} } })); // no owner
    Bytes noOwner = list;
    noOwner[kHeaderSize + 5 + 16 + 2] = 0; // owner length 0
    CHECK_FALSE(decodeReply(noOwner));

    // ManagerGet answers as Get, ManagerPut as Store, ManagerChange with a count.
    CHECK(std::get<ManagerGetRequest>(roundTrip(ManagerGetRequest{ someId() })).id == someId());
    auto g = decodeReply(keep(encoded(encodeReply(buffer(), Op::ManagerGet, 1, GetReply{ view("pw") }))));
    REQUIRE(g);
    CHECK(text(std::get<GetReply>(g->body).value) == "pw");
    CHECK_FALSE(encodeReply(buffer(), Op::ManagerGet, 1, StoreReply{}));
    auto c = decodeReply(encoded(encodeReply(buffer(), Op::ManagerChange, 1, ManagerChangeReply{ 7 })));
    REQUIRE(c);
    CHECK(std::get<ManagerChangeReply>(c->body).changed == 7);

    // ManagerPut: a new entry (id zero) carries every field; a change at least one, only those named.
    const ManagerPutRequest create{ {},           kPutAll,       "exe:/usr/bin/git",
                                    "web",        "token",       { { "host", "x" } },
                                    "text/plain", view("s3cret") };
    const Bytes put = encoded(encodeRequest(buffer(), 1, create));
    CHECK(put
          == hex("1300 0000 01000000 00000000000000000000000000000000 1f"
                 "10 6578653a2f7573722f62696e2f676974 03 776562 0500 746f6b656e 0100 04 686f7374 0100 78"
                 "0a 746578742f706c61696e 06000000 733363726574"));
    const auto p = std::get<ManagerPutRequest>(roundTrip(create));
    CHECK(p.owner == "exe:/usr/bin/git");
    CHECK(text(p.value) == "s3cret");
    checkTruncations(put, decodeRequest);
    CHECK_FALSE(encodeRequest(buffer(), 1, putRequest({}, kPutLabel))); // new needs every field
    CHECK_FALSE(encodeRequest(buffer(), 1, putRequest(someId(), 0))); // a change needs one
    CHECK_FALSE(encodeRequest(buffer(), 1, putRequest(someId(), 0x20))); // unknown bit
    CHECK_FALSE(encodeRequest(buffer(), 1, putRequest(someId(), kPutOwner, ""))); // empty owner
    const std::string longOwner = "exe:/" + std::string(kMaxOwner, 'a');
    CHECK_FALSE(encodeRequest(buffer(), 1, putRequest(someId(), kPutOwner, longOwner)));
    const auto relabel = std::get<ManagerPutRequest>(roundTrip(putRequest(someId(), kPutLabel, {}, {}, "new")));
    CHECK(relabel.mask == kPutLabel);
    CHECK(relabel.label == "new");
    CHECK(encoded(encodeRequest(buffer(), 1, putRequest(someId(), kPutCollection, {}, "g")))
          == hex("1300 0000 01000000 a0a1a2a3a4a5a6a7a8a9aaabacadaeaf 02 01 67"));
    Bytes badMask = encoded(encodeRequest(buffer(), 1, putRequest(someId(), kPutCollection, {}, "g")));
    badMask[kHeaderSize + 16] = 0;
    CHECK_FALSE(decodeRequest(badMask));
    Bytes newPartial = encoded(encodeRequest(buffer(), 1, putRequest(someId(), kPutCollection, {}, "g")));
    std::fill_n(newPartial.begin() + kHeaderSize, 16, 0); // zero id with a partial mask
    CHECK_FALSE(decodeRequest(newPartial));

    // ManagerChange: action, the collection only for SetCollection, 1..1024 ids.
    CHECK(encoded(encodeRequest(buffer(), 1, ManagerChangeRequest{ ManagerAction::Unmark, {}, { someId() } }))
          == hex("1400 0000 01000000 02 0100 a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"));
    const Bytes move = encoded(
            encodeRequest(buffer(), 1, ManagerChangeRequest{ ManagerAction::SetCollection, "w", { someId() } }));
    CHECK(move == hex("1400 0000 01000000 03 01 77 0100 a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"));
    const auto mv = std::get<ManagerChangeRequest>(
            roundTrip(ManagerChangeRequest{ ManagerAction::SetCollection, "work", { someId(), SecretId{} } }));
    CHECK(mv.collection == "work");
    CHECK(mv.ids.size() == 2);
    checkTruncations(move, decodeRequest);
    CHECK_FALSE(encodeRequest(buffer(), 1, ManagerChangeRequest{ ManagerAction::Delete, {}, {} }));
    CHECK_FALSE(encodeRequest(buffer(), 1, ManagerChangeRequest{ static_cast<ManagerAction>(4), {}, { someId() } }));
    CHECK(encodeRequest(buffer(), 1, ManagerChangeRequest{ ManagerAction::Delete, {}, std::vector<SecretId>(1024) }));
    CHECK_FALSE(
            encodeRequest(buffer(), 1, ManagerChangeRequest{ ManagerAction::Delete, {}, std::vector<SecretId>(1025) }));
    Bytes zeroCount =
            encoded(encodeRequest(buffer(), 1, ManagerChangeRequest{ ManagerAction::Delete, {}, { someId() } }));
    zeroCount[kHeaderSize + 1] = 0;
    CHECK_FALSE(decodeRequest(zeroCount));
    Bytes action0 = zeroCount;
    action0[kHeaderSize] = 0;
    CHECK_FALSE(decodeRequest(action0));
}

TEST_CASE("The ManagerAccess prompt and its answer (a Consent)")
{
    const Bytes p = encoded(encodePrompt(buffer(), 3, ManagerAccessPrompt{ "/usr/bin/bsecret-manager" }));
    Bytes expected = hex("0a02 0000 03000000 1800");
    const std::string_view exe = "/usr/bin/bsecret-manager";
    expected.insert(expected.end(), exe.begin(), exe.end());
    CHECK(p == expected);
    auto d = decodePrompt(p);
    REQUIRE(d);
    CHECK(std::get<ManagerAccessPrompt>(d->prompt).exe == "/usr/bin/bsecret-manager");
    checkTruncations(p, decodePrompt);
    CHECK_FALSE(takesSecret(kManagerAccessPrompt));
    auto a = decodeAnswer(encoded(encodeAnswer(buffer(), kManagerAccessPrompt, 3, Consent::AllowOnce)));
    REQUIRE(a);
    CHECK(std::get<Consent>(a->answer) == Consent::AllowOnce);
    CHECK_FALSE(encodeAnswer(buffer(), kManagerAccessPrompt, 3, Consent::AllowAlways)); // never offered here
    CHECK_FALSE(encodeAnswer(buffer(), kManagerAccessPrompt, 3, UnlockAnswer{}));
}

TEST_CASE("CustodySet (handoff 10, stage 2): keep and new items, bytes, round trips, bounds")
{
    // Type 21; count u8; each item: type u16 — 0 keep + index u8, 2 card + slot u8 + label str8, 3/4/5 nothing.
    const CustodySetRequest set{ { { kCustodyKeep, 1, 0, {} },
                                   { kCustodyPiv, 0, 0x84, "work" },
                                   { kCustodyKeep, 0, 0, {} },
                                   { kCustodyPassphrase, 0, 0, {} } } };
    CHECK(encoded(encodeRequest(buffer(), 1, set))
          == hex("1500 0000 01000000 04 0000 01 0200 84 04 776f726b 0000 00 0400"));
    const auto back = std::get<CustodySetRequest>(roundTrip(set));
    REQUIRE(back.items.size() == 4);
    CHECK(back.items[0].type == kCustodyKeep);
    CHECK(back.items[0].index == 1);
    CHECK(back.items[1].type == kCustodyPiv);
    CHECK(back.items[1].slot == 0x84);
    CHECK(back.items[1].label == "work");
    CHECK(back.items[3].type == kCustodyPassphrase);
    for (uint16_t type : { kCustodyTpm, kCustodyRecovery })
        CHECK(std::get<CustodySetRequest>(roundTrip(CustodySetRequest{ { { type, 0, 0, {} } } })).items[0].type
              == type);
    checkTruncations(encoded(encodeRequest(buffer(), 1, set)), decodeRequest);

    // Bounds: 1..16 items, an index below 16, a known custody type, a card label of at most 64 bytes.
    CHECK_FALSE(encodeRequest(buffer(), 1, CustodySetRequest{}));
    CHECK_FALSE(encodeRequest(buffer(), 1, CustodySetRequest{ std::vector<CustodyItem>(17) }));
    CHECK(encodeRequest(buffer(), 1, CustodySetRequest{ std::vector<CustodyItem>(16) }));
    CHECK_FALSE(encodeRequest(buffer(), 1, CustodySetRequest{ { { kCustodyKeep, 16, 0, {} } } }));
    CHECK_FALSE(encodeRequest(buffer(), 1, CustodySetRequest{ { { 1, 0, 0, {} } } })); // retired P-256
    CHECK_FALSE(encodeRequest(buffer(), 1, CustodySetRequest{ { { 6, 0, 0, {} } } }));
    const std::string label65(65, 'x');
    CHECK_FALSE(encodeRequest(buffer(), 1, CustodySetRequest{ { { kCustodyPiv, 0, 0x82, label65 } } }));
    CHECK(decodeRequest(hex("1500 0000 01000000 00")).error().code == Errc::Malformed); // no item
    CHECK(decodeRequest(hex("1500 0000 01000000 01 0000 10")).error().code == Errc::Malformed); // index 16
    CHECK(decodeRequest(hex("1500 0000 01000000 01 0100")).error().code == Errc::Malformed); // type 1
    CHECK(decodeRequest(hex("1500 0000 01000000 01 0400 00")).error().code == Errc::Malformed); // trailing byte
    Bytes many = hex("1500 0000 01000000 11");
    for (int i = 0; i < 17; ++i)
        many.insert(many.end(), { 0x05, 0x00 });
    CHECK(decodeRequest(many).error().code == Errc::Malformed); // 17 items
    Bytes long65 = hex("1500 0000 01000000 01 0200 82 41");
    long65.insert(long65.end(), 65, 'x');
    CHECK(decodeRequest(long65).error().code == Errc::Malformed);

    // Its reply has no fields.
    CHECK(encoded(encodeReply(buffer(), Op::CustodySet, 1, EmptyReply{})) == hex("1580 0000 01000000 00 00000000"));
    CHECK_FALSE(encodeReply(buffer(), Op::CustodySet, 1, CardInfoReply{}));
}

TEST_CASE("CardInfo and Status's TPM flag: bytes, round trips, bounds")
{
    // The manager's ops, which the broker checks clean for the core's gate: 17..24 (stage 2's live run found 21 and 22
    // left out of the broker's own range).
    for (uint16_t op = 1; op <= 26; ++op)
        CHECK(managerOp(static_cast<Op>(op)) == (op >= 17 && op <= 24));
    CHECK(encoded(encodeRequest(buffer(), 2, CardInfoRequest{})) == hex("1600 0000 02000000"));
    roundTrip(CardInfoRequest{});
    CHECK(decodeRequest(hex("1600 0000 02000000 00")).error().code == Errc::Malformed);

    // reader u8, present u8, PIN tries i16, PUK tries i16, management key alg u8 and default u8, then count u8 x
    // (slot, alg, used-by).
    const CardInfoReply full{ true,
                              true,
                              5,
                              3,
                              0x03,
                              KeyDefault::Unknown,
                              { { 0x9A, 0x14, kUsedBySsh }, { 0x83, 0x14, kUsedByVault }, { 0x84, 0x00, 0 } } };
    const Bytes info = encoded(encodeReply(buffer(), Op::CardInfo, 2, full));
    CHECK(info == hex("1680 0000 02000000 00 00000000 01 01 0500 0300 03 02 03 9a1402 831401 840000"));
    auto d = decodeReply(info);
    REQUIRE(d);
    const auto &card = std::get<CardInfoReply>(d->body);
    CHECK(card.reader);
    CHECK(card.present);
    CHECK(card.pinTries == 5);
    CHECK(card.pukTries == 3);
    CHECK(card.keyAlg == 0x03);
    CHECK(card.keyDefault == KeyDefault::Unknown);
    REQUIRE(card.cardSlots.size() == 3);
    CHECK(card.cardSlots[0].usedBy == kUsedBySsh);
    CHECK(card.cardSlots[1].usedBy == kUsedByVault);
    CHECK(card.cardSlots[2].alg == 0);
    checkTruncations(info, decodeReply);
    CHECK(encoded(encodeReply(buffer(), Op::CardInfo, 2, d->body)) == info);
    // Nothing known: no reader, unknown tries.
    CHECK(encoded(encodeReply(buffer(), Op::CardInfo, 2, CardInfoReply{}))
          == hex("1680 0000 02000000 00 00000000 00 00 ffff ffff 00 02 00"));
    auto withSlots = [&](std::vector<CardSlot> s) {
        CardInfoReply r = full;
        r.cardSlots = std::move(s);
        return r;
    };
    CHECK_FALSE(encodeReply(buffer(), Op::CardInfo, 2, CardInfoReply{ false, true, -1, -1, 0, KeyDefault::No, {} }));
    CHECK_FALSE(encodeReply(
            buffer(), Op::CardInfo, 2,
            CardInfoReply{ true, false, -1, -1, 0, KeyDefault::No, { { 0x83, 0x14, 0 } } })); // absent, a slot
    CHECK_FALSE(encodeReply(buffer(), Op::CardInfo, 2, CardInfoReply{ true, true, -2, 3, 0, KeyDefault::No, {} }));
    CHECK_FALSE(encodeReply(buffer(), Op::CardInfo, 2, CardInfoReply{ true, true, 5, -2, 0, KeyDefault::No, {} }));
    CHECK_FALSE(encodeReply(buffer(), Op::CardInfo, 2, CardInfoReply{ true, true, 5, 3, 0, KeyDefault{ 3 }, {} }));
    for (const int slot : { 0x9B, 0x9F, 0x81, 0x96, 0x80 })
        CHECK_FALSE(encodeReply(buffer(), Op::CardInfo, 2, withSlots({ { static_cast<uint8_t>(slot), 0, 0 } })));
    CHECK_FALSE(encodeReply(buffer(), Op::CardInfo, 2, withSlots({ { 0x83, 0x14, 4 } }))); // an unknown user
    CHECK_FALSE(encodeReply(buffer(), Op::CardInfo, 2, withSlots({ { 0x83, 0x14, 1 }, { 0x83, 0x14, 1 } }))); // twice
    std::vector<CardSlot> every{ { 0x9A, 0, 0 }, { 0x9C, 0, 0 }, { 0x9D, 0, 0 }, { 0x9E, 0, 0 } };
    for (unsigned slot = 0x82; slot <= 0x95; ++slot)
        every.push_back({ static_cast<uint8_t>(slot), 0x14, 3 });
    CHECK(every.size() == kMaxCardSlots);
    CHECK(encodeReply(buffer(), Op::CardInfo, 2, withSlots(every)));
    every.push_back({ 0x82, 0, 0 });
    CHECK_FALSE(encodeReply(buffer(), Op::CardInfo, 2, withSlots(every)));
    CHECK_FALSE(decodeReply(hex("1680 0000 02000000 00 00000000 02 00 ffff ffff 00 02 00"))); // reader 2
    CHECK_FALSE(decodeReply(hex("1680 0000 02000000 00 00000000 00 01 ffff ffff 00 02 00"))); // a card, no reader
    CHECK_FALSE(decodeReply(hex("1680 0000 02000000 00 00000000 01 00 ffff ffff 00 02 01 831400"))); // absent, a slot
    CHECK_FALSE(decodeReply(hex("1680 0000 02000000 00 00000000 01 01 feff ffff 00 02 00"))); // tries -2
    CHECK_FALSE(decodeReply(hex("1680 0000 02000000 00 00000000 01 01 0500 0300 03 03 00"))); // default 3
    CHECK_FALSE(decodeReply(hex("1680 0000 02000000 00 00000000 01 01 0500 0300 03 02 01 9b0300"))); // 9B
    CHECK_FALSE(decodeReply(hex("1680 0000 02000000 00 00000000 01 01 0500 0300 03 02 01 831404"))); // used-by 4
    CHECK_FALSE(decodeReply(hex("1680 0000 02000000 00 00000000 01 01 0500 0300 03 02 02 831400 831400")));
    Bytes many = hex("1680 0000 02000000 00 00000000 01 01 0500 0300 03 02 19");
    for (int i = 0; i < 25; ++i)
        many.insert(many.end(), { static_cast<uint8_t>(0x82 + i % 20), 0x14, 0x00 });
    CHECK_FALSE(decodeReply(many));

    // Status ends with tpm u8 after sso.
    const Bytes status = encoded(encodeReply(buffer(), Op::Status, 1, StatusReply{ true, {}, false, true }));
    CHECK(status == hex("0180 0000 01000000 00 00000000 01 00 00 01"));
    auto s = decodeReply(status);
    REQUIRE(s);
    CHECK(std::get<StatusReply>(s->body).tpm);
    Bytes bad = status;
    bad.back() = 2;
    CHECK_FALSE(decodeReply(bad));
    checkTruncations(status, decodeReply);
}

TEST_CASE("ConfirmCustody and RecoveryChoice prompts and their answers")
{
    // 0x020C: exe str16, rotate u8, count u8 (1..32) x (change u8 1..3, custody u16, label str8).
    const ConfirmCustodyPrompt confirm{
        "/m",
        true,
        { { CustodyChange::Kept, 2, "work" }, { CustodyChange::Added, 5, {} }, { CustodyChange::Removed, 4, {} } }
    };
    const Bytes p = encoded(encodePrompt(buffer(), 4, confirm));
    CHECK(p == hex("0c02 0000 04000000 0200 2f6d 01 03 01 0200 04 776f726b 02 0500 00 03 0400 00"));
    auto d = decodePrompt(p);
    REQUIRE(d);
    const auto &c = std::get<ConfirmCustodyPrompt>(d->prompt);
    CHECK(c.exe == "/m");
    CHECK(c.rotate);
    REQUIRE(c.lines.size() == 3);
    CHECK(c.lines[0].change == CustodyChange::Kept);
    CHECK(c.lines[0].label == "work");
    CHECK(c.lines[2].change == CustodyChange::Removed);
    CHECK(c.lines[2].custody == 4);
    checkTruncations(p, decodePrompt);
    CHECK(encoded(encodePrompt(buffer(), 4, d->prompt)) == p);
    CHECK_FALSE(encodePrompt(buffer(), 4, ConfirmCustodyPrompt{ "/m", false, {} }));
    CHECK_FALSE(encodePrompt(buffer(), 4, ConfirmCustodyPrompt{ "/m", false, std::vector<CustodyLine>(33) }));
    CHECK(encodePrompt(buffer(), 4, ConfirmCustodyPrompt{ "/m", false, std::vector<CustodyLine>(32) }));
    CHECK_FALSE(encodePrompt(buffer(), 4, ConfirmCustodyPrompt{ "/m", false, { { CustodyChange{ 4 }, 2, {} } } }));
    CHECK_FALSE(encodePrompt(buffer(), 4, ConfirmCustodyPrompt{ "/m", false, { { CustodyChange{ 0 }, 2, {} } } }));
    CHECK_FALSE(decodePrompt(hex("0c02 0000 04000000 0000 02 01 01 0200 00"))); // rotate 2
    CHECK_FALSE(decodePrompt(hex("0c02 0000 04000000 0000 00 00"))); // no line
    CHECK_FALSE(decodePrompt(hex("0c02 0000 04000000 0000 00 01 04 0200 00"))); // change 4
    Bytes lines33 = hex("0c02 0000 04000000 0000 00 21");
    for (int i = 0; i < 33; ++i)
        lines33.insert(lines33.end(), { 0x01, 0x05, 0x00, 0x00 });
    CHECK_FALSE(decodePrompt(lines33));
    CHECK_FALSE(takesSecret(kConfirmCustodyPrompt));
    auto yes = decodeAnswer(encoded(encodeAnswer(buffer(), kConfirmCustodyPrompt, 4, Consent::AllowOnce)));
    REQUIRE(yes);
    CHECK(std::get<Consent>(yes->answer) == Consent::AllowOnce);
    CHECK_FALSE(encodeAnswer(buffer(), kConfirmCustodyPrompt, 4, Consent::AllowAlways));

    // 0x020D: again u8. Answered as a secret: 0 cancelled; 1 + u8 length (0..64): empty = a new key, else the key.
    const Bytes r = encoded(encodePrompt(buffer(), 5, RecoveryChoicePrompt{ true }));
    CHECK(r == hex("0d02 0000 05000000 01"));
    auto rd = decodePrompt(r);
    REQUIRE(rd);
    CHECK(std::get<RecoveryChoicePrompt>(rd->prompt).again);
    CHECK_FALSE(std::get<RecoveryChoicePrompt>(decodePrompt(hex("0d02 0000 05000000 00"))->prompt).again);
    CHECK_FALSE(decodePrompt(hex("0d02 0000 05000000 02")));
    checkTruncations(r, decodePrompt);
    CHECK(takesSecret(kRecoveryChoicePrompt));
    const Bytes fresh = encoded(encodeAnswer(buffer(), kRecoveryChoicePrompt, 5, UnlockAnswer{ false, {} }));
    CHECK(fresh == hex("0d82 0000 05000000 00 00000000 01 00"));
    auto f = decodeAnswer(fresh);
    REQUIRE(f);
    CHECK_FALSE(std::get<UnlockAnswer>(f->answer).cancelled);
    CHECK(std::get<UnlockAnswer>(f->answer).pin.empty());
    const Bytes typed = encoded(encodeAnswer(buffer(), kRecoveryChoicePrompt, 5, UnlockAnswer{ false, view("AB") }));
    CHECK(typed == hex("0d82 0000 05000000 00 00000000 01 02 4142"));
    CHECK(encoded(encodeAnswer(buffer(), kRecoveryChoicePrompt, 5, UnlockAnswer{}))
          == hex("0d82 0000 05000000 00 00000000 00"));
    const std::string long65(65, 'A');
    CHECK_FALSE(encodeAnswer(buffer(), kRecoveryChoicePrompt, 5, UnlockAnswer{ false, view(long65) }));
    CHECK_FALSE(encodeAnswer(buffer(), kRecoveryChoicePrompt, 5, Consent::AllowOnce));
    Bytes over = hex("0d82 0000 05000000 00 00000000 01 41");
    over.insert(over.end(), 65, 'A');
    CHECK_FALSE(decodeAnswer(over));
    // Unlock still takes no empty answer.
    CHECK_FALSE(encodeAnswer(buffer(), kUnlockPrompt, 5, UnlockAnswer{ false, {} }));
}

TEST_CASE("CardPin and CardGenerate: bytes, round trips, bounds")
{
    // 23 CardPin: action u8, 1..3; no reply fields.
    CHECK(encoded(encodeRequest(buffer(), 3, CardPinRequest{ CardAction::ChangePuk })) == hex("1700 0000 03000000 02"));
    for (const CardAction a : { CardAction::ChangePin, CardAction::ChangePuk, CardAction::UnblockPin })
        CHECK(std::get<CardPinRequest>(roundTrip(CardPinRequest{ a })).action == a);
    CHECK_FALSE(encodeRequest(buffer(), 3, CardPinRequest{ CardAction::Generate })); // the prompt's only
    CHECK_FALSE(encodeRequest(buffer(), 3, CardPinRequest{ CardAction{ 0 } }));
    for (const char *bad :
         { "1700 0000 03000000 00", "1700 0000 03000000 04", "1700 0000 03000000", "1700 0000 03000000 0101" })
        CHECK(decodeRequest(hex(bad)).error().code == Errc::Malformed);
    CHECK(encoded(encodeReply(buffer(), Op::CardPin, 3, EmptyReply{})) == hex("1780 0000 03000000 00 00000000"));
    CHECK_FALSE(encodeReply(buffer(), Op::CardPin, 3, CardInfoReply{}));
    // A refusal with the tries left (PinRefused 11, detail 4).
    CHECK(encoded(encodeError(buffer(), Op::CardPin, 3, { Errc::PinRefused, 4 }))
          == hex("1780 0000 03000000 0b 04000000"));

    // 24 CardGenerate: slot u8, any (the core refuses all but the retired slots); the reply is the 97-byte point.
    CHECK(encoded(encodeRequest(buffer(), 4, CardGenerateRequest{ 0x84 })) == hex("1800 0000 04000000 84"));
    CHECK(std::get<CardGenerateRequest>(roundTrip(CardGenerateRequest{ 0x9A })).slot == 0x9A);
    CHECK(decodeRequest(hex("1800 0000 04000000")).error().code == Errc::Malformed);
    CHECK(decodeRequest(hex("1800 0000 04000000 8400")).error().code == Errc::Malformed);
    CardGenerateReply made;
    made.point.fill(0x33);
    made.point[0] = 0x04;
    const Bytes point = encoded(encodeReply(buffer(), Op::CardGenerate, 4, made));
    CHECK(point.size() == kHeaderSize + 5 + kP384Point);
    CHECK(Bytes(point.begin(), point.begin() + 14) == hex("1880 0000 04000000 00 00000000 04"));
    auto d = decodeReply(point);
    REQUIRE(d);
    CHECK(std::get<CardGenerateReply>(d->body).point == made.point);
    checkTruncations(point, decodeReply);
    Bytes longer = point;
    longer.push_back(0);
    CHECK_FALSE(decodeReply(longer));
    Bytes compressed = point;
    compressed[kHeaderSize + 5] = 0x02;
    CHECK_FALSE(decodeReply(compressed));
    made.point[0] = 0x02;
    CHECK_FALSE(encodeReply(buffer(), Op::CardGenerate, 4, made));
    CHECK_FALSE(encodeReply(buffer(), Op::CardGenerate, 4, EmptyReply{}));
}

TEST_CASE("CardSecret prompt (0x020B) and its answer")
{
    // exe str16, action u8 (1..4), what u8 (1..5), tries i16, slot u8, alg u8.
    const CardSecretPrompt pin{ "/m", CardAction::ChangePin, CardSecret::Pin, 5, 0, 0 };
    const Bytes p = encoded(encodePrompt(buffer(), 6, pin));
    CHECK(p == hex("0b02 0000 06000000 0200 2f6d 01 01 0500 00 00"));
    auto d = decodePrompt(p);
    REQUIRE(d);
    const auto &c = std::get<CardSecretPrompt>(d->prompt);
    CHECK(c.exe == "/m");
    CHECK(c.action == CardAction::ChangePin);
    CHECK(c.what == CardSecret::Pin);
    CHECK(c.tries == 5);
    checkTruncations(p, decodePrompt);
    CHECK(encoded(encodePrompt(buffer(), 6, d->prompt)) == p);
    const CardSecretPrompt key{ "/m", CardAction::Generate, CardSecret::ManagementKey, -1, 0x84, 0x03 };
    const Bytes k = encoded(encodePrompt(buffer(), 7, key));
    CHECK(k == hex("0b02 0000 07000000 0200 2f6d 04 05 ffff 84 03"));
    CHECK(std::get<CardSecretPrompt>(decodePrompt(k)->prompt).slot == 0x84);
    CHECK_FALSE(encodePrompt(buffer(), 6, CardSecretPrompt{ "/m", CardAction{ 0 }, CardSecret::Pin, 5, 0, 0 }));
    CHECK_FALSE(encodePrompt(buffer(), 6, CardSecretPrompt{ "/m", CardAction{ 5 }, CardSecret::Pin, 5, 0, 0 }));
    CHECK_FALSE(encodePrompt(buffer(), 6, CardSecretPrompt{ "/m", CardAction::ChangePin, CardSecret{ 0 }, 5, 0, 0 }));
    CHECK_FALSE(encodePrompt(buffer(), 6, CardSecretPrompt{ "/m", CardAction::ChangePin, CardSecret{ 6 }, 5, 0, 0 }));
    CHECK_FALSE(encodePrompt(buffer(), 6, CardSecretPrompt{ "/m", CardAction::ChangePin, CardSecret::Pin, -2, 0, 0 }));
    for (const char *bad :
         { "0b02 0000 06000000 0200 2f6d 00 01 0500 00 00", "0b02 0000 06000000 0200 2f6d 05 01 0500 00 00",
           "0b02 0000 06000000 0200 2f6d 01 00 0500 00 00", "0b02 0000 06000000 0200 2f6d 01 06 0500 00 00",
           "0b02 0000 06000000 0200 2f6d 01 01 feff 00 00", "0b02 0000 06000000 0200 2f6d 01 01 0500 00 00 00" })
        CHECK_FALSE(decodePrompt(hex(bad)));

    // Answered as a secret: cancelled, or 1..64 bytes (a PIN, a PUK, the management key's 32..64 hex digits).
    CHECK(takesSecret(kCardSecretPrompt));
    const std::string hexKey(64, 'a');
    const Bytes a = encoded(encodeAnswer(buffer(), kCardSecretPrompt, 7, UnlockAnswer{ false, view(hexKey) }));
    auto answer = decodeAnswer(a);
    REQUIRE(answer);
    CHECK(text(std::get<UnlockAnswer>(answer->answer).pin) == hexKey);
    CHECK(encoded(encodeAnswer(buffer(), kCardSecretPrompt, 7, UnlockAnswer{}))
          == hex("0b82 0000 07000000 00 00000000 00"));
    CHECK_FALSE(encodeAnswer(buffer(), kCardSecretPrompt, 7, UnlockAnswer{ false, {} })); // never empty
    const std::string long65(65, 'a');
    CHECK_FALSE(encodeAnswer(buffer(), kCardSecretPrompt, 7, UnlockAnswer{ false, view(long65) }));
    CHECK_FALSE(encodeAnswer(buffer(), kCardSecretPrompt, 7, Consent::AllowOnce));
    CHECK_FALSE(decodeAnswer(hex("0b82 0000 07000000 00 00000000 01 00")));
}
