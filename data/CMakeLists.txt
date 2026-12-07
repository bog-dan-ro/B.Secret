# SPDX-License-Identifier: GPL-3.0-or-later
# The session bus config for B.QS (docs/secret-service.md): B.Secret's activation file for
# org.freedesktop.secrets first (its directory is relative to the config, so one file serves this build
# tree and any install prefix), then the stock session config, then no monitoring.
include(GNUInstallDirs)
set(BSECRET_DBUS_SESSION_CONF /usr/share/dbus-1/session.conf
    CACHE FILEPATH "The stock session bus config that B.QS's bus includes")
set(dir ${PROJECT_BINARY_DIR}/share/bsecret/dbus-1)
configure_file(dbus/session.conf.in ${dir}/session.conf @ONLY)
configure_file(dbus/org.freedesktop.secrets.service ${dir}/services/org.freedesktop.secrets.service COPYONLY)
install(DIRECTORY ${dir} DESTINATION ${CMAKE_INSTALL_DATADIR}/bsecret)
