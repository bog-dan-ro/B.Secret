# SPDX-License-Identifier: GPL-3.0-or-later
add_library(bsecret_test_main OBJECT main.cpp)
target_link_libraries(bsecret_test_main PUBLIC doctest::doctest)

function(bsecret_test name)
    add_executable(${name} ${ARGN})
    target_link_libraries(${name} PRIVATE bsecret_test_main)
    add_test(NAME ${name} COMMAND ${name})
endfunction()

bsecret_test(bsecret-test-base AuditTests.cpp BytesTests.cpp SecureArenaTests.cpp)
target_link_libraries(bsecret-test-base PRIVATE bsecret_base)

# The exec'd peer of the identity tests (not a test itself: blade-test.sh runs bsecret-test-*).
add_executable(bsecret-peer-helper PeerHelper.cpp)
bsecret_test(bsecret-test-identity IdentityTests.cpp CleanTests.cpp)
target_link_libraries(bsecret-test-identity PRIVATE bsecret_identity)
target_compile_definitions(bsecret-test-identity PRIVATE BSECRET_TEST_PEER="$<TARGET_FILE:bsecret-peer-helper>")
add_dependencies(bsecret-test-identity bsecret-peer-helper)

bsecret_test(bsecret-test-proto ProtoTests.cpp)
target_link_libraries(bsecret-test-proto PRIVATE bsecret_proto)

bsecret_test(bsecret-test-core CardCoreTests.cpp CardWatchTests.cpp CoreTests.cpp CustodyCoreTests.cpp
             ManagerCoreTests.cpp SshCoreTests.cpp SsoCoreTests.cpp)
target_link_libraries(bsecret-test-core PRIVATE bsecret_core PkgConfig::sodium OpenSSL::Crypto)
if(BSECRET_HAVE_TPM)
    # The TPM custody through CustodySet, against a fresh swtpm (skipped without swtpm).
    target_compile_definitions(bsecret-test-core PRIVATE BSECRET_HAVE_TPM)
    add_test(NAME bsecret-test-core-tpm COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/with-swtpm.sh $<TARGET_FILE:bsecret-test-core>
             "--test-case=*swtpm*")
    set_tests_properties(bsecret-test-core-tpm PROPERTIES SKIP_RETURN_CODE 77)
endif()

# The core's confinement, one case per restriction, in forked children; and the broker's flags.
bsecret_test(bsecret-test-confine ConfineTests.cpp)
target_link_libraries(bsecret-test-confine PRIVATE bsecret_core)

# The real bsecret-core and bsecretd, with a fake B.QS and this test as the client.
bsecret_test(bsecret-test-service ServiceTests.cpp)
target_link_libraries(bsecret-test-service PRIVATE bsecret_custody bsecret_proto)
target_compile_definitions(bsecret-test-service PRIVATE BSECRET_TEST_CORE="$<TARGET_FILE:bsecret-core>")
add_dependencies(bsecret-test-service bsecret-core bsecretd)

# The CLI against the real service, and the two-program acceptance test.
bsecret_test(bsecret-test-cli CliTests.cpp)
target_link_libraries(bsecret-test-cli PRIVATE bsecret_custody bsecret_proto)
target_compile_definitions(bsecret-test-cli PRIVATE BSECRET_TEST_CORE="$<TARGET_FILE:bsecret-core>"
                                                   BSECRET_TEST_CLI="$<TARGET_FILE:bsecret>")
add_dependencies(bsecret-test-cli bsecret bsecret-core bsecretd)

# The Secret Service shim on a private session bus with this tree's bus config: secret-tool and a copy of
# it as the two programs, dbus-monitor as the eavesdropper (cases skipped without the tools).
find_program(BSECRET_DBUS_DAEMON dbus-daemon)
find_program(BSECRET_SECRET_TOOL secret-tool)
find_program(BSECRET_DBUS_MONITOR dbus-monitor)
bsecret_test(bsecret-test-secretservice SecretServiceTests.cpp)
target_link_libraries(bsecret-test-secretservice PRIVATE bsecret_custody bsecret_proto PkgConfig::systemd)
target_compile_definitions(bsecret-test-secretservice PRIVATE BSECRET_TEST_CORE="$<TARGET_FILE:bsecret-core>"
    BSECRET_TEST_BUS_CONFIG="${PROJECT_BINARY_DIR}/share/bsecret/dbus-1/session.conf"
    BSECRET_TEST_DBUS_DAEMON="${BSECRET_DBUS_DAEMON}" BSECRET_TEST_SECRET_TOOL="${BSECRET_SECRET_TOOL}"
    BSECRET_TEST_DBUS_MONITOR="${BSECRET_DBUS_MONITOR}")
add_dependencies(bsecret-test-secretservice bsecret-core bsecretd)

# bsecret-askpass and pinentry-bsecret against the real service; ssh-keygen as a real requester.
find_program(BSECRET_SSH_KEYGEN ssh-keygen)
bsecret_test(bsecret-test-ask AskTests.cpp)
target_link_libraries(bsecret-test-ask PRIVATE bsecret_custody bsecret_proto)
target_compile_definitions(bsecret-test-ask PRIVATE BSECRET_TEST_CORE="$<TARGET_FILE:bsecret-core>"
    BSECRET_TEST_ASKPASS="$<TARGET_FILE:bsecret-askpass>" BSECRET_TEST_PINENTRY="$<TARGET_FILE:pinentry-bsecret>"
    BSECRET_TEST_SSH_KEYGEN="${BSECRET_SSH_KEYGEN}")
add_dependencies(bsecret-test-ask bsecret-core bsecretd bsecret-askpass pinentry-bsecret)

# B.Secret's SSH agent through the real programs, with no request that reaches a card.
bsecret_test(bsecret-test-agent AgentTests.cpp)
target_link_libraries(bsecret-test-agent PRIVATE bsecret_custody bsecret_proto PkgConfig::sodium)
target_compile_definitions(bsecret-test-agent PRIVATE BSECRET_TEST_CORE="$<TARGET_FILE:bsecret-core>")
add_dependencies(bsecret-test-agent bsecret-core bsecretd)

# pinentry-bsecret's Assuan session against a fake asker.
bsecret_test(bsecret-test-pinentry PinentryTests.cpp)
target_link_libraries(bsecret-test-pinentry PRIVATE bsecret_pinentry)

bsecret_test(bsecret-test-crypto CryptoTests.cpp)
target_link_libraries(bsecret-test-crypto PRIVATE bsecret_crypto)

bsecret_test(bsecret-test-vault VaultTests.cpp CustodyTests.cpp)
target_link_libraries(bsecret-test-vault PRIVATE bsecret_custody)

add_library(bsecret_transcript STATIC Hex.hpp Transcript.cpp Transcript.hpp)
target_link_libraries(bsecret_transcript PUBLIC bsecret_piv)

# B.Secret's SSH agent without a process: the agent codec, SSH blobs, ssh's destination, known_hosts.
bsecret_test(bsecret-test-ssh SshTests.cpp)
target_link_libraries(bsecret-test-ssh PRIVATE bsecret_transcript bsecret_proto)
target_compile_definitions(bsecret-test-ssh PRIVATE BSECRET_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/apdu")

bsecret_test(bsecret-test-piv PivTests.cpp)
target_link_libraries(bsecret-test-piv PRIVATE bsecret_transcript)
target_compile_definitions(bsecret-test-piv PRIVATE BSECRET_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/apdu")

# The live card round trip: run by hand (tools/blade-piv-live.sh), not by ctest.
add_executable(bsecret-piv-live PivLive.cpp)
target_link_libraries(bsecret-piv-live PRIVATE bsecret_transcript bsecret_proto)

# The TPM custody against a fresh swtpm (with-swtpm.sh; skipped without swtpm), and the live
# round trip on a real TPM, run by hand (bsecret-tpm-live).
if(BSECRET_HAVE_TPM)
    add_executable(bsecret-test-tpm TpmTests.cpp)
    target_link_libraries(bsecret-test-tpm PRIVATE bsecret_test_main bsecret_tpm)
    add_test(NAME bsecret-test-tpm COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/with-swtpm.sh $<TARGET_FILE:bsecret-test-tpm>)
    set_tests_properties(bsecret-test-tpm PROPERTIES SKIP_RETURN_CODE 77)

    add_executable(bsecret-tpm-live TpmLive.cpp)
    target_link_libraries(bsecret-tpm-live PRIVATE bsecret_tpm)
endif()

# What the programs may link (layout §2): the broker no crypto, card or TPM library; the core no libsystemd; none of
# them Qt, which only the manager links — and it nothing that holds or handles a key.
add_test(NAME bsecretd-needed COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/check-needed.sh $<TARGET_FILE:bsecretd>
         libsodium libcrypto libssl libpcsclite libtss2 libQt)
add_test(NAME bsecret-needed COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/check-needed.sh $<TARGET_FILE:bsecret>
         libsodium libcrypto libssl libpcsclite libtss2 libsystemd libQt)
add_test(NAME bsecret-askpass-needed COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/check-needed.sh $<TARGET_FILE:bsecret-askpass>
         libsodium libcrypto libssl libpcsclite libtss2 libsystemd libQt)
add_test(NAME pinentry-bsecret-needed COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/check-needed.sh $<TARGET_FILE:pinentry-bsecret>
         libsodium libcrypto libssl libpcsclite libtss2 libsystemd libQt)
add_test(NAME bsecret-core-needed COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/check-needed.sh $<TARGET_FILE:bsecret-core>
         libsystemd libQt)
# BSecret::Session, the library itself (the shared object) with the codec as its core, scripts as its core, and the real
# one. $ORIGIN: blade-test.sh runs a copy with the library beside it.
add_executable(bsecret-test-session SessionTests.cpp)
target_link_libraries(bsecret-test-session PRIVATE bsecret_session bsecret_prompt doctest::doctest)
target_compile_definitions(bsecret-test-session PRIVATE BSECRET_TEST_CORE="$<TARGET_FILE:bsecret-core>"
                                                        BSECRET_TEST_CLI="$<TARGET_FILE:bsecret>")
set_target_properties(bsecret-test-session PROPERTIES BUILD_RPATH "$ORIGIN")
add_dependencies(bsecret-test-session bsecret bsecret-core bsecretd)
add_test(NAME bsecret-test-session COMMAND bsecret-test-session)
# Qt Core and nothing more of Qt, and nothing that holds or handles a key.
add_test(NAME bsecret-session-needed COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/check-needed.sh $<TARGET_FILE:bsecret_session>
         libQt6Gui libQt6Widgets libQt6DBus libsodium libcrypto libssl libpcsclite libtss2 libsystemd)
if(BSECRET_WITH_MANAGER)
    # The manager's window against a fake broker, offscreen; renders for review land in this build directory.
    add_executable(bsecret-test-manager ManagerTests.cpp)
    target_link_libraries(bsecret-test-manager PRIVATE bsecret_manager_ui doctest::doctest)
    target_compile_definitions(bsecret-test-manager PRIVATE BSECRET_TEST_RENDERS="${CMAKE_CURRENT_BINARY_DIR}")
    add_test(NAME bsecret-test-manager COMMAND bsecret-test-manager)
    set_tests_properties(bsecret-test-manager PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
    add_test(NAME bsecret-manager-needed COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/check-needed.sh $<TARGET_FILE:bsecret-manager>
             libsodium libcrypto libssl libpcsclite libtss2 libsystemd)
endif()
