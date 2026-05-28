cmake_minimum_required(VERSION 3.10)
project(aktualizr-tee C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 14)

# ------------------------------------------------------------------ #
# Dependencies                                                         #
# ------------------------------------------------------------------ #

find_package(OpenSSL REQUIRED)

# libteec (OP-TEE Client Library) — installed by OP-TEE build or package
find_library(TEEC_LIB teec REQUIRED
    HINTS /usr/lib /usr/local/lib)

find_path(TEEC_INCLUDE_DIR tee_client_api.h
    HINTS /usr/include /usr/local/include
    PATH_SUFFIXES optee)

if(NOT TEEC_INCLUDE_DIR)
    message(FATAL_ERROR
        "tee_client_api.h not found.\n"
        "Install optee_client or set TEEC_INCLUDE_DIR manually.")
endif()

# ------------------------------------------------------------------ #
# Host library: TEE keystore wrapper                                   #
# ------------------------------------------------------------------ #

add_library(tee_keystore STATIC
    host/tee_keystore.cc)

target_include_directories(tee_keystore PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${TEEC_INCLUDE_DIR})

target_link_libraries(tee_keystore PUBLIC
    ${TEEC_LIB})

# ------------------------------------------------------------------ #
# Host library: OpenSSL ENGINE adapter                                 #
# ------------------------------------------------------------------ #

add_library(openssl_engine_tee STATIC
    host/openssl_engine_tee.cc)

target_include_directories(openssl_engine_tee PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR})

target_link_libraries(openssl_engine_tee PUBLIC
    tee_keystore
    OpenSSL::SSL
    OpenSSL::Crypto)

# ------------------------------------------------------------------ #
# Test executable                                                      #
# ------------------------------------------------------------------ #

add_executable(ta_unit_test
    tests/ta_unit_test.c)

target_include_directories(ta_unit_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${TEEC_INCLUDE_DIR})

target_link_libraries(ta_unit_test PRIVATE
    tee_keystore)

enable_testing()
add_test(NAME ta_unit_test COMMAND ta_unit_test)

# ------------------------------------------------------------------ #
# Notes                                                                #
# ------------------------------------------------------------------ #
# The TA (ta/) is cross-compiled for the target ARM SoC separately:
#
#   export TA_DEV_KIT_DIR=<optee_os>/export-ta_arm64
#   make -C ta/
#
# The resulting ta/a6f79d6e-1b2c-4f8a-9bc3-d1e5f2a87b4c.ta must be
# installed to /lib/optee_armtz/ on the target filesystem.
