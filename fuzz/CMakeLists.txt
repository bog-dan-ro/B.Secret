# SPDX-License-Identifier: GPL-3.0-or-later
# Host only, clang, with BSECRET_SANITIZE="address;undefined". Run with fuzz/run.sh.
add_executable(bsecret-fuzz-vault FuzzVault.cpp)
target_link_libraries(bsecret-fuzz-vault PRIVATE bsecret_vault)
target_link_options(bsecret-fuzz-vault PRIVATE -fsanitize=fuzzer)
if(BSECRET_HAVE_TPM)
    target_link_libraries(bsecret-fuzz-vault PRIVATE bsecret_tpm)
    target_compile_definitions(bsecret-fuzz-vault PRIVATE BSECRET_HAVE_TPM)
endif()

add_executable(bsecret-fuzz-proto FuzzProto.cpp)
target_link_libraries(bsecret-fuzz-proto PRIVATE bsecret_proto)
target_link_options(bsecret-fuzz-proto PRIVATE -fsanitize=fuzzer)

add_executable(bsecret-fuzz-piv FuzzPiv.cpp)
target_link_libraries(bsecret-fuzz-piv PRIVATE bsecret_piv)
target_link_options(bsecret-fuzz-piv PRIVATE -fsanitize=fuzzer)

add_executable(bsecret-fuzz-pinentry FuzzPinentry.cpp)
target_link_libraries(bsecret-fuzz-pinentry PRIVATE bsecret_pinentry)
target_link_options(bsecret-fuzz-pinentry PRIVATE -fsanitize=fuzzer)

add_executable(bsecret-fuzz-ssh FuzzSsh.cpp)
target_link_libraries(bsecret-fuzz-ssh PRIVATE bsecret_proto)
target_link_options(bsecret-fuzz-ssh PRIVATE -fsanitize=fuzzer)

add_executable(bsecret-fuzz-seeds MakeSeeds.cpp)
target_link_libraries(bsecret-fuzz-seeds PRIVATE bsecret_custody bsecret_proto)
