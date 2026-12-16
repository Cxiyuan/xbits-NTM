cmake_minimum_required(VERSION 3.15 FATAL_ERROR)
project(xbits_db_tns_tests LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(xbits_tns_decoder_test
    tns_decoder_test.cc
    ../../src/tns/tns_crypto.cc
    ../../src/tns/tns_protocol.cc
    ../../src/tns/tns_decoder.cc
    ../../src/common/observation.cc)

target_include_directories(xbits_tns_decoder_test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../../src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../../src/tns")
target_compile_options(xbits_tns_decoder_test PRIVATE -Wall -Wextra -Werror)

enable_testing()
add_test(NAME xbits_tns_decoder_test COMMAND xbits_tns_decoder_test)
