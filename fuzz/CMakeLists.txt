# SPDX-License-Identifier: GPL-3.0-or-later
# Host only, clang, with BSECRET_SANITIZE="address;undefined". Run with fuzz/run.sh.
add_executable(bsecret-fuzz-vault FuzzVault.cpp)
target_link_libraries(bsecret-fuzz-vault PRIVATE bsecret_vault)
target_link_options(bsecret-fuzz-vault PRIVATE -fsanitize=fuzzer)

add_executable(bsecret-fuzz-seeds MakeSeeds.cpp)
target_link_libraries(bsecret-fuzz-seeds PRIVATE bsecret_custody)
