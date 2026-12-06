# SPDX-License-Identifier: GPL-3.0-or-later
add_library(bsecret_test_main OBJECT main.cpp)
target_link_libraries(bsecret_test_main PUBLIC doctest::doctest)

function(bsecret_test name)
    add_executable(${name} ${ARGN})
    target_link_libraries(${name} PRIVATE bsecret_test_main)
    add_test(NAME ${name} COMMAND ${name})
endfunction()

bsecret_test(bsecret-test-base BytesTests.cpp SecureArenaTests.cpp)
target_link_libraries(bsecret-test-base PRIVATE bsecret_base)

bsecret_test(bsecret-test-crypto CryptoTests.cpp)
target_link_libraries(bsecret-test-crypto PRIVATE bsecret_crypto)

bsecret_test(bsecret-test-vault VaultTests.cpp CustodyTests.cpp)
target_link_libraries(bsecret-test-vault PRIVATE bsecret_custody)

