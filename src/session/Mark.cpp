// SPDX-License-Identifier: LGPL-3.0-or-later
#include "session/Mark.hpp"

#include <QCoreApplication>
#include <QRandomGenerator>

namespace bsecret::session {

namespace {

struct Colour
{
    uint32_t rgb;
    const char *name;
};

// Far apart in hue and readable on a grey panel.
constexpr Colour kPalette[Mark::kColours] = {
    { 0xd62728, QT_TRANSLATE_NOOP("BSecretMark", "red") },
    { 0xff7f0e, QT_TRANSLATE_NOOP("BSecretMark", "orange") },
    { 0xc9a800, QT_TRANSLATE_NOOP("BSecretMark", "yellow") },
    { 0x2ca02c, QT_TRANSLATE_NOOP("BSecretMark", "green") },
    { 0x17a6b8, QT_TRANSLATE_NOOP("BSecretMark", "turquoise") },
    { 0x1f5fd6, QT_TRANSLATE_NOOP("BSecretMark", "blue") },
    { 0x8c4fc4, QT_TRANSLATE_NOOP("BSecretMark", "purple") },
    { 0xe0479e, QT_TRANSLATE_NOOP("BSecretMark", "pink") },
};

constexpr const char *kShapeNames[Mark::kShapes] = {
    QT_TRANSLATE_NOOP("BSecretMark", "circle"),   QT_TRANSLATE_NOOP("BSecretMark", "square"),
    QT_TRANSLATE_NOOP("BSecretMark", "triangle"), QT_TRANSLATE_NOOP("BSecretMark", "diamond"),
    QT_TRANSLATE_NOOP("BSecretMark", "star"),     QT_TRANSLATE_NOOP("BSecretMark", "cross"),
    QT_TRANSLATE_NOOP("BSecretMark", "hexagon"),  QT_TRANSLATE_NOOP("BSecretMark", "drop"),
};

} // namespace

Mark Mark::random()
{
    QRandomGenerator *random = QRandomGenerator::system();
    return { int(random->bounded(kShapes)), int(random->bounded(kColours)) };
}

uint32_t Mark::rgb() const
{
    return kPalette[colour % kColours].rgb;
}

QString Mark::description() const
{
    //: The session's B.Secret mark in words: "a <colour> <shape>"
    return QCoreApplication::translate("BSecretMark", "a %1 %2")
            .arg(QCoreApplication::translate("BSecretMark", kPalette[colour % kColours].name),
                 QCoreApplication::translate("BSecretMark", kShapeNames[shape % kShapes]));
}

} // namespace bsecret::session
