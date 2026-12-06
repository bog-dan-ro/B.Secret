// SPDX-License-Identifier: GPL-3.0-or-later
#include "Transcript.hpp"

#include "Hex.hpp"

#include <algorithm>

#include <fstream>
#include <sstream>

namespace bsecret::test {

namespace {

std::string toHex(ByteView b)
{
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (uint8_t v : b) {
        out.push_back(digits[v >> 4]);
        out.push_back(digits[v & 15]);
    }
    return out;
}

} // namespace

std::string readFile(const std::string &path)
{
    std::ifstream in(path);
    std::stringstream s;
    s << in.rdbuf();
    return s.str();
}

Transcript parseTranscript(const std::string &text)
{
    Transcript t;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#')
            continue;
        if (line.starts_with("= ")) {
            const size_t space = line.find(' ', 2);
            t.values[line.substr(2, space - 2)] = hex(space == std::string::npos ? "" : line.substr(space + 1));
        } else if (line == "open") {
            t.events.push_back({ Event::Open, {}, {}, false });
        } else if (line.starts_with("> ")) {
            t.events.push_back({ Event::Exchange, hex(line.substr(2)), {}, false });
        } else if (line.starts_with("<") && !t.events.empty()) {
            t.events.back().response = hex(line.size() > 2 ? line.substr(2) : "");
        } else if (line.starts_with("close ")) {
            t.events.push_back({ Event::Close, {}, {}, line == "close reset" });
        }
    }
    return t;
}

std::string formatTranscript(const Transcript &t)
{
    std::string out = "# B.Secret PIV transcript\n";
    for (const auto &[name, value] : t.values)
        out += "= " + name + " " + toHex(value) + "\n";
    for (const Event &e : t.events) {
        if (e.kind == Event::Open)
            out += "open\n";
        else if (e.kind == Event::Close)
            out += e.reset ? "close reset\n" : "close leave\n";
        else
            out += "> " + toHex(e.command) + "\n< " + toHex(e.response) + "\n";
    }
    return out;
}

const Event *ReplayTransport::next(Event::Kind kind, const char *what)
{
    if (!m_error.empty())
        return nullptr;
    if (m_next >= m_events.size() || m_events[m_next].kind != kind) {
        m_error = std::string("unexpected ") + what + " at event " + std::to_string(m_next);
        return nullptr;
    }
    return &m_events[m_next++];
}

Result<void> ReplayTransport::open()
{
    if (!next(Event::Open, "open"))
        return fail(Errc::Transport, -1);
    ++m_opened;
    return {};
}

Result<size_t> ReplayTransport::transmit(ByteView command, std::span<uint8_t> response)
{
    const Event *e = next(Event::Exchange, "command");
    if (!e)
        return fail(Errc::Transport, -1);
    if (!std::ranges::equal(e->command, command)) {
        m_error = "command " + toHex(command) + " where the recording has " + toHex(e->command);
        return fail(Errc::Transport, -1);
    }
    if (e->response.empty())
        return fail(Errc::Transport, -2);
    if (e->response.size() > response.size()) {
        m_error = "response buffer too small";
        return fail(Errc::Transport, -1);
    }
    std::ranges::copy(e->response, response.begin());
    return e->response.size();
}

void ReplayTransport::close(bool reset)
{
    const Event *e = next(Event::Close, "close");
    if (e && e->reset != reset)
        m_error = std::string("close ") + (reset ? "reset" : "leave") + " where the recording has the other";
}

Result<void> RecordingTransport::open()
{
    auto r = m_inner.open();
    if (r)
        events.push_back({ Event::Open, {}, {}, false });
    return r;
}

Result<size_t> RecordingTransport::transmit(ByteView command, std::span<uint8_t> response)
{
    auto n = m_inner.transmit(command, response);
    Event e{ Event::Exchange, Bytes(command.begin(), command.end()), {}, false };
    if (n)
        e.response.assign(response.begin(), response.begin() + static_cast<std::ptrdiff_t>(*n));
    events.push_back(std::move(e));
    return n;
}

void RecordingTransport::close(bool reset)
{
    m_inner.close(reset);
    events.push_back({ Event::Close, {}, {}, reset });
}

} // namespace bsecret::test
