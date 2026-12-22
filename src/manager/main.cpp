// SPDX-License-Identifier: GPL-3.0-or-later
// bsecret-manager, shown as "B.Secret" (handoff 10, docs/manager.md): what B.Secret keeps for you and your programs.
#include "MainWindow.hpp"

#include <QApplication>

#include <sys/resource.h>

int main(int argc, char **argv)
{
    // Before Qt starts (docs/manager.md, "The manager process"): any process of the user could otherwise switch on
    // the accessibility bus and read this window or press its buttons (measured, handoff 10 § 7.4) — Qt reads
    // AT_SPI_BUS_ADDRESS and gives up on a bus it cannot reach. Wayland only, so no X11 client can drive or read it
    // through XWayland. No core file with the listing in it. (Stays dumpable: B.Secret identifies it by /proc.)
    qputenv("AT_SPI_BUS_ADDRESS", "unix:path=/dev/null");
    qunsetenv("QT_LINUX_ACCESSIBILITY_ALWAYS_ON");
    if (qEnvironmentVariableIsSet("WAYLAND_DISPLAY"))
        qputenv("QT_QPA_PLATFORM", "wayland");
    const rlimit noCore{ 0, 0 };
    setrlimit(RLIMIT_CORE, &noCore);

    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("bsecret-manager"));
    QApplication::setApplicationDisplayName(QStringLiteral("B.Secret"));
    QApplication::setDesktopFileName(QStringLiteral("bsecret-manager"));
    bsecret::manager::MainWindow window;
    window.show();
    window.start();
    return app.exec();
}
