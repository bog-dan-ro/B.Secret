// SPDX-License-Identifier: GPL-3.0-or-later
// Recorded PIV card sessions (tests/apdu/*.txt) and the transports that record and replay them.
//   # comment
//   = name hex          a value the test needs (vault id, recipient body, master, PIN)
//   open                a session begins
//   > hex               command APDU
//   < hex               response (data || SW); an empty response replays a transport failure
//   close reset|leave   the session ends, with or without a card reset
#pragma once

#include "custody/piv/ApduTransport.hpp"

#include <map>
#include <string>
#include <vector>

namespace bsecret::test {

struct Event
{
    enum Kind { Open, Exchange, Close } kind = Open;
    Bytes command;
    Bytes response;
    bool reset = false;
};

struct Transcript
{
    std::map<std::string, Bytes> values;
    std::vector<Event> events;
};

Transcript parseTranscript(const std::string &text);
std::string formatTranscript(const Transcript &t);
std::string readFile(const std::string &path);

// Plays events back; anything the code under test does that the recording does not have, in
// that order, fails the call and is described by error().
class ReplayTransport final : public piv::ApduTransport
{
public:
    explicit ReplayTransport(std::vector<Event> events) : m_events(std::move(events)) { }
    Result<void> open() override;
    Result<size_t> transmit(ByteView command, std::span<uint8_t> response) override;
    void close(bool reset) override;

    bool finished() const { return m_next == m_events.size(); }
    const std::string &error() const { return m_error; }
    size_t opened() const { return m_opened; }

private:
    const Event *next(Event::Kind kind, const char *what);

    std::vector<Event> m_events;
    size_t m_next = 0;
    size_t m_opened = 0;
    std::string m_error;
};

// Forwards to a real transport and keeps what passed.
class RecordingTransport final : public piv::ApduTransport
{
public:
    explicit RecordingTransport(piv::ApduTransport &inner) : m_inner(inner) { }
    Result<void> open() override;
    Result<size_t> transmit(ByteView command, std::span<uint8_t> response) override;
    void close(bool reset) override;

    std::vector<Event> events;

private:
    piv::ApduTransport &m_inner;
};

} // namespace bsecret::test
