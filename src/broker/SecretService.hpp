// SPDX-License-Identifier: GPL-3.0-or-later
// The Secret Service shim: org.freedesktop.secrets on the session bus B.QS starts (docs/secret-service.md).
// Every call that needs the vault becomes native requests (docs/protocols.md §1) that the broker sends to
// the core as Forwards, with the caller's identity taken from the bus's ProcessFD only; the D-Bus reply
// goes out when the core has answered, prompts included. No keys and no crypto here: sessions are plain.
#pragma once

#include "base/Bytes.hpp"
#include "proto/Native.hpp"

#include <functional>
#include <map>
#include <memory>
#include <string>
#include <systemd/sd-bus.h>
#include <systemd/sd-event.h>
#include <vector>

namespace bsecret::broker {

struct BusUnref
{
    void operator()(sd_bus *b) const { sd_bus_flush_close_unref(b); }
};
struct MessageUnref
{
    void operator()(sd_bus_message *m) const { sd_bus_message_unref(m); }
};
struct SlotUnref
{
    void operator()(sd_bus_slot *s) const { sd_bus_slot_unref(s); }
};
using Bus = std::unique_ptr<sd_bus, BusUnref>;
using Message = std::unique_ptr<sd_bus_message, MessageUnref>;
using Slot = std::unique_ptr<sd_bus_slot, SlotUnref>;

class SecretService
{
public:
    static constexpr uint32_t kConnBit = 0x80000000; // the core-channel connection numbers of D-Bus calls
    static constexpr size_t kMaxCalls = 64;
    using ToCore = std::function<void(ByteView forward)>;

    // On the bus $DBUS_SESSION_BUS_ADDRESS names, and only that one; owns org.freedesktop.secrets without
    // queueing. nullptr (logged) when there is no such bus or the name has another owner.
    static std::unique_ptr<SecretService> start(sd_event *event, ToCore toCore);
    SecretService(const SecretService &) = delete;
    SecretService &operator=(const SecretService &) = delete;
    ~SecretService();

    // The core's reply to one of this shim's Forwards (conn has kConnBit).
    void back(uint32_t conn, ByteView reply);

    struct Call;

private:
    explicit SecretService(ToCore toCore);
    static int onMessage(sd_bus_message *m, void *self, sd_bus_error *error);
    static int onCredentials(sd_bus_message *m, void *call, sd_bus_error *error);

    int dispatch(sd_bus_message *m);
    int begin(sd_bus_message *m, std::unique_ptr<Call> call);
    void identified(Call &c, sd_bus_message *credentials);
    void step(Call &c);
    void send(Call &c, const proto::Request &request);
    void replied(Call &c, const proto::DecodedReply &reply);
    void finish(Call &c, Message reply);
    void fail(Call &c, const Error &error);
    void fail(Call &c, const char *name, const char *text);

    ToCore m_toCore;
    Bus m_bus;
    Slot m_object;
    std::map<uint32_t, std::unique_ptr<Call>> m_calls;
    uint32_t m_next = 0;
    std::vector<uint8_t> m_request;
    std::vector<uint8_t> m_forward;
};

} // namespace bsecret::broker
