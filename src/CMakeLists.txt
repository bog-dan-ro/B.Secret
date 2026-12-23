# SPDX-License-Identifier: GPL-3.0-or-later
# One static library per directory; executables link only what they are allowed to.
include(GNUInstallDirs)

# libc only
add_library(bsecret_base STATIC
    base/Audit.cpp base/Audit.hpp
    base/Bytes.cpp base/Bytes.hpp
    base/Error.cpp base/Error.hpp
    base/Fd.hpp
    base/Process.cpp base/Process.hpp
    base/SecureArena.cpp base/SecureArena.hpp)
target_include_directories(bsecret_base PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

# Peer identity from the kernel (SO_PEERPIDFD, PIDFD_GET_INFO); libc only.
add_library(bsecret_identity STATIC identity/Clean.cpp identity/Clean.hpp identity/Identity.cpp identity/Identity.hpp)
target_link_libraries(bsecret_identity PUBLIC bsecret_base)

# Frame codecs of the native, broker<->core and prompt protocols (docs/protocols.md); libc only, every
# decoder a fuzz target.
add_library(bsecret_proto STATIC
    proto/CoreChannel.cpp proto/CoreChannel.hpp
    proto/Native.cpp proto/Native.hpp
    proto/Prompt.cpp proto/Prompt.hpp
    proto/SshAgent.cpp proto/SshAgent.hpp
    proto/Wire.cpp proto/Wire.hpp)
target_link_libraries(bsecret_proto PUBLIC bsecret_identity) # the broker's word on a peer: identity::Clean

# The only library that may include sodium.h or openssl/*.
add_library(bsecret_crypto STATIC
    crypto/Block.cpp
    crypto/Crypto.hpp
    crypto/P384.cpp
    crypto/Sodium.cpp
    crypto/Verify.cpp)
target_link_libraries(bsecret_crypto PUBLIC bsecret_base PRIVATE PkgConfig::sodium OpenSSL::Crypto)

add_library(bsecret_vault STATIC
    vault/Recipient.cpp vault/Recipient.hpp
    vault/Vault.cpp vault/Vault.hpp
    vault/VaultFile.cpp vault/VaultFile.hpp)
target_link_libraries(bsecret_vault PUBLIC bsecret_crypto)

add_library(bsecret_custody STATIC
    custody/Passphrase.cpp custody/Passphrase.hpp
    custody/Recovery.cpp custody/Recovery.hpp)
target_link_libraries(bsecret_custody PUBLIC bsecret_vault)

# The PIV card custody; libpcsclite only here.
add_library(bsecret_piv STATIC
    custody/piv/ApduTransport.hpp
    custody/piv/PcscTransport.cpp custody/piv/PcscTransport.hpp
    custody/piv/Piv.cpp custody/piv/Piv.hpp)
target_link_libraries(bsecret_piv PUBLIC bsecret_vault PkgConfig::pcsclite)

# The TPM 2.0 custody; tpm2-tss only here.
if(BSECRET_HAVE_TPM)
    add_library(bsecret_tpm STATIC custody/tpm/Tpm.cpp custody/tpm/Tpm.hpp)
    target_link_libraries(bsecret_tpm PUBLIC bsecret_vault PRIVATE PkgConfig::tss2)
endif()

# bsecret-core's request handling, unlock and prompt client; the executable comes with the broker.
add_library(bsecret_core STATIC
    core/Card.cpp
    core/Confine.cpp core/Confine.hpp
    core/Core.cpp core/Core.hpp
    core/Custody.cpp
    core/Enrol.cpp core/Enrol.hpp
    core/Entries.hpp
    core/Manager.cpp
    core/Prompter.cpp core/Prompter.hpp
    core/Ssh.cpp
    core/Unlock.cpp core/Unlock.hpp)
target_link_libraries(bsecret_core PUBLIC bsecret_custody bsecret_piv bsecret_proto bsecret_identity)
if(BSECRET_HAVE_TPM)
    target_link_libraries(bsecret_core PUBLIC bsecret_tpm)
    target_compile_definitions(bsecret_core PRIVATE BSECRET_HAVE_TPM)
endif()

# The two programs B.QS's bsecret-core runs, side by side: the core finds bsecretd in its own directory.

add_executable(bsecret-core core/main.cpp)
target_link_libraries(bsecret-core PRIVATE bsecret_core)
# The one executable the manager operations answer (docs/manager.md): where bsecret-manager is installed. Empty
# without the manager. A cache variable, for a tree installed under another prefix than it was configured with.
if(BSECRET_WITH_MANAGER)
    set(BSECRET_MANAGER_PATH "${CMAKE_INSTALL_FULL_BINDIR}/bsecret-manager" CACHE STRING "Installed bsecret-manager")
else()
    set(BSECRET_MANAGER_PATH "" CACHE STRING "Installed bsecret-manager" FORCE)
endif()
target_compile_definitions(bsecret-core PRIVATE BSECRET_MANAGER_PATH="${BSECRET_MANAGER_PATH}")
if(BSECRET_HAVE_TPM)
    target_compile_definitions(bsecret-core PRIVATE BSECRET_HAVE_TPM)
endif()

# bsecretd: base, proto, identity and libsystemd only (sd-event, and sd-bus for the Secret Service shim);
# no keys, no crypto.
add_executable(bsecretd broker/Agent.cpp broker/Agent.hpp
    broker/Broker.cpp broker/Broker.hpp broker/SecretService.cpp broker/SecretService.hpp
    broker/SecretServiceWire.cpp broker/SecretServiceWire.hpp
    broker/main.cpp)
target_link_libraries(bsecretd PRIVATE bsecret_proto bsecret_identity PkgConfig::systemd)

set_target_properties(bsecret-core bsecretd PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/libexec)
install(TARGETS bsecret-core bsecretd RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/bsecret)

# bsecret: the command-line client; base and proto only.
add_library(bsecret_client STATIC cli/Client.cpp cli/Client.hpp)
target_link_libraries(bsecret_client PUBLIC bsecret_proto)
add_executable(bsecret cli/main.cpp)
target_link_libraries(bsecret PRIVATE bsecret_client)

# The askpass and the pinentry of a B.QS session (handoff 05, A): clients like bsecret; nothing stored.
add_library(bsecret_pinentry STATIC cli/Pinentry.cpp cli/Pinentry.hpp)
target_link_libraries(bsecret_pinentry PUBLIC bsecret_proto)
target_compile_definitions(bsecret_pinentry PRIVATE BSECRET_VERSION="${PROJECT_VERSION}")
add_executable(bsecret-askpass cli/askpass_main.cpp)
target_link_libraries(bsecret-askpass PRIVATE bsecret_client)
add_executable(pinentry-bsecret cli/pinentry_main.cpp)
target_link_libraries(pinentry-bsecret PRIVATE bsecret_client bsecret_pinentry)

set_target_properties(bsecret bsecret-askpass pinentry-bsecret PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
install(TARGETS bsecret bsecret-askpass pinentry-bsecret RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

# bsecret-manager (handoff 10, docs/manager.md): Qt Widgets, the codecs, nothing else of B.Secret — no keys, no crypto,
# card or TPM library. Its window lives in a library for the tests.
if(BSECRET_WITH_MANAGER)
    find_package(Qt6 6.8 REQUIRED COMPONENTS Widgets)
    add_library(bsecret_manager_ui STATIC
        manager/Card.cpp manager/Card.hpp
        manager/Connection.cpp manager/Connection.hpp
        manager/Custodies.cpp manager/Custodies.hpp
        manager/EntryDialog.cpp manager/EntryDialog.hpp
        manager/EntryModel.cpp manager/EntryModel.hpp
        manager/MainWindow.cpp manager/MainWindow.hpp)
    set_target_properties(bsecret_manager_ui PROPERTIES AUTOMOC ON)
    target_link_libraries(bsecret_manager_ui PUBLIC Qt6::Widgets bsecret_proto)
    add_executable(bsecret-manager manager/main.cpp)
    target_link_libraries(bsecret-manager PRIVATE bsecret_manager_ui)
    set_target_properties(bsecret-manager PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
    install(TARGETS bsecret-manager RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

# BSecret::Prompt: the prompt channel's codec and the little of base it needs, LGPL-3.0-or-later (R2). A desktop uses
# BSecret::Session below; this one is for its tests, which play the core.
add_library(bsecret_prompt STATIC
    base/Bytes.cpp base/Bytes.hpp
    base/Error.cpp base/Error.hpp
    proto/Prompt.cpp proto/Prompt.hpp
    proto/Wire.cpp proto/Wire.hpp)
target_include_directories(bsecret_prompt PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
                                                 $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/bsecret>)
target_compile_features(bsecret_prompt PUBLIC cxx_std_23)
set_target_properties(bsecret_prompt PROPERTIES EXPORT_NAME Prompt)

# BSecret::Session (docs/session.md): what a desktop needs to run B.Secret, LGPL-3.0-or-later, Qt Core only — the core's
# supervisor and prompt channel, the prompts as models, the session's mark. A shared object, so that a new prompt type
# reaches an installed desktop with the core that asks it. SOVERSION: bump it when Prompt, Answer, Refusal, Mark or
# Channel changes for its users; a new prompt type does not.
find_package(Qt6 6.8 REQUIRED COMPONENTS Core)
add_library(bsecret_session SHARED
    session/Channel.cpp session/Channel.hpp
    session/Export.hpp
    session/Mark.cpp session/Mark.hpp
    session/Prompt.cpp session/Prompt.hpp
    session/Texts.cpp session/Texts.hpp)
target_include_directories(bsecret_session PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
                                                  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/bsecret>)
target_compile_features(bsecret_session PUBLIC cxx_std_23)
target_compile_definitions(bsecret_session PRIVATE BSECRET_SESSION_BUILD)
target_link_libraries(bsecret_session PUBLIC Qt6::Core PRIVATE bsecret_prompt)
set_target_properties(bsecret_session PROPERTIES AUTOMOC ON EXPORT_NAME Session OUTPUT_NAME bsecret-session
                                                 VERSION ${PROJECT_VERSION} SOVERSION 1)
install(TARGETS bsecret_session EXPORT BSecretTargets LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(FILES session/Channel.hpp session/Export.hpp session/Mark.hpp session/Prompt.hpp
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/bsecret/session)
install(TARGETS bsecret_prompt EXPORT BSecretTargets ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(FILES base/Bytes.hpp base/Error.hpp DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/bsecret/base)
install(FILES proto/Prompt.hpp proto/Wire.hpp DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/bsecret/proto)
install(EXPORT BSecretTargets NAMESPACE BSecret:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/BSecret)
export(EXPORT BSecretTargets NAMESPACE BSecret:: FILE ${PROJECT_BINARY_DIR}/BSecretTargets.cmake)
# BSecret_CORE: the bsecret-core B.QS starts, BSecret_CLI, the bsecret client (for its tests), BSecret_ASKPASS,
# bsecret-askpass (the session's SSH_ASKPASS), and
# BSecret_SESSION_BUS_CONFIG, the config of the session bus B.QS starts (data/), relative to wherever the
# package is found: installed, or built here for the build tree's config.
include(CMakePackageConfigHelpers)
set(BSECRET_CORE_PATH ${CMAKE_INSTALL_LIBEXECDIR}/bsecret/bsecret-core)
set(BSECRET_CLI_PATH ${CMAKE_INSTALL_BINDIR}/bsecret)
set(BSECRET_ASKPASS_PATH ${CMAKE_INSTALL_BINDIR}/bsecret-askpass)
set(BSECRET_SESSION_BUS_CONFIG_PATH ${CMAKE_INSTALL_DATADIR}/bsecret/dbus-1/session.conf)
configure_package_config_file(${PROJECT_SOURCE_DIR}/cmake/BSecretConfig.cmake.in
                              ${PROJECT_BINARY_DIR}/install/BSecretConfig.cmake
                              INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/BSecret
                              PATH_VARS BSECRET_CORE_PATH BSECRET_CLI_PATH BSECRET_ASKPASS_PATH BSECRET_SESSION_BUS_CONFIG_PATH)
install(FILES ${PROJECT_BINARY_DIR}/install/BSecretConfig.cmake DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/BSecret)
set(BSECRET_CORE_PATH libexec/bsecret-core)
set(BSECRET_CLI_PATH bin/bsecret)
set(BSECRET_ASKPASS_PATH bin/bsecret-askpass)
set(BSECRET_SESSION_BUS_CONFIG_PATH share/bsecret/dbus-1/session.conf)
configure_package_config_file(${PROJECT_SOURCE_DIR}/cmake/BSecretConfig.cmake.in ${PROJECT_BINARY_DIR}/BSecretConfig.cmake
                              INSTALL_DESTINATION ${PROJECT_BINARY_DIR} INSTALL_PREFIX ${PROJECT_BINARY_DIR}
                              PATH_VARS BSECRET_CORE_PATH BSECRET_CLI_PATH BSECRET_ASKPASS_PATH BSECRET_SESSION_BUS_CONFIG_PATH)
