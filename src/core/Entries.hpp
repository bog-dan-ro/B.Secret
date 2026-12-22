// SPDX-License-Identifier: GPL-3.0-or-later
// Small helpers on vault entries shared by the core's request handlers (Core.cpp, Manager.cpp).
#pragma once

#include "proto/Native.hpp"
#include "vault/Vault.hpp"

#include <algorithm>

namespace bsecret::core {

inline bool sameBytes(ByteView a, ByteView b)
{
    return std::ranges::equal(a, b);
}

inline bool uniqueNames(const proto::Attributes &a)
{
    for (size_t i = 0; i < a.size(); ++i) {
        for (size_t j = i + 1; j < a.size(); ++j) {
            if (a[i].name == a[j].name)
                return false;
        }
    }
    return true;
}

inline proto::Attributes views(const std::vector<vault::Attribute> &in)
{
    proto::Attributes out;
    for (const vault::Attribute &a : in)
        out.push_back({ a.name, a.value });
    return out;
}

inline std::vector<vault::Attribute> copies(const proto::Attributes &in)
{
    std::vector<vault::Attribute> out;
    for (const proto::Attribute &a : in)
        out.push_back({ std::string(a.name), std::string(a.value) });
    return out;
}

// The entry's metadata as the wire encodes it: at most proto::kMaxMetadata (handoff 10).
inline bool metadataFits(const vault::Entry &e)
{
    return proto::metadataSize(e.collection, e.label, views(e.attributes), e.contentType) <= proto::kMaxMetadata;
}

inline std::string_view text(ByteView b)
{
    return { reinterpret_cast<const char *>(b.data()), b.size() };
}

} // namespace bsecret::core
