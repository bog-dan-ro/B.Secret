// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <QtGlobal>

#ifdef BSECRET_SESSION_BUILD
#  define BSECRET_SESSION_EXPORT Q_DECL_EXPORT
#else
#  define BSECRET_SESSION_EXPORT Q_DECL_IMPORT
#endif
