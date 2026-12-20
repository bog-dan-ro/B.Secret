// SPDX-License-Identifier: GPL-3.0-or-later
// The audit log (docs/hardening.md, H8): one line per event, "event key=value ...", to syslog(3) with
// facility LOG_AUTHPRIV, which journald files in the user's own journal (readable by him, not writable
// by his processes). BSECRET_AUDIT=stderr writes the lines to stderr instead (the tests). Never values,
// PINs, labels, attributes or collection names: callers pass identifiers and outcomes only.
#pragma once

#include "base/Bytes.hpp"
#include "base/Error.hpp"

#include <initializer_list>
#include <string>
#include <string_view>

namespace bsecret::audit {

struct Field
{
    std::string_view key;
    std::string_view value;
};

// Before confinement: connects to the syslog socket now (LOG_NDELAY). ident must outlive the process.
void open(const char *ident);
void event(std::string_view name, std::initializer_list<Field> fields);

// A value as it appears in a line: bytes outside 0x21..0x7e and '"', '\\', '=' become \xHH, so a
// value (an executable path) cannot forge a field or a line.
std::string escape(std::string_view value);
std::string hex(ByteView bytes);
// A short token for a result: "ok" is the caller's; these are the errors ("not-found", "pin-refused").
const char *errorName(Errc code);

} // namespace bsecret::audit
