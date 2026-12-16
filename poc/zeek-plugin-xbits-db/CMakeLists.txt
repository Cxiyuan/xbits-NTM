cmake_minimum_required(VERSION 3.15 FATAL_ERROR)

project(ZeekPlugin_XbitsDb LANGUAGES CXX)

if (NOT DEFINED ZEEK_ROOT OR ZEEK_ROOT STREQUAL "")
    if (DEFINED ENV{ZEEK_ROOT} AND NOT "$ENV{ZEEK_ROOT}" STREQUAL "")
        set(ZEEK_ROOT "$ENV{ZEEK_ROOT}")
    else()
        set(ZEEK_ROOT "/opt/xbits/zeek")
    endif()
endif()

set(ZEEK_CONFIG_BIN "${ZEEK_ROOT}/bin/zeek-config")
if (NOT EXISTS "${ZEEK_CONFIG_BIN}")
    message(FATAL_ERROR "zeek-config not found under ZEEK_ROOT=${ZEEK_ROOT}")
endif()
execute_process(
    COMMAND "${ZEEK_CONFIG_BIN}" --version
    OUTPUT_VARIABLE ZEEK_CONFIG_VERSION
    OUTPUT_STRIP_TRAILING_WHITESPACE
    RESULT_VARIABLE ZEEK_CONFIG_RC)
if (NOT ZEEK_CONFIG_RC EQUAL 0 OR NOT ZEEK_CONFIG_VERSION STREQUAL "9.0.2")
    message(FATAL_ERROR "xbits-db requires Zeek 9.0.2, got '${ZEEK_CONFIG_VERSION}'")
endif()

list(PREPEND CMAKE_PREFIX_PATH "${ZEEK_ROOT}")
list(PREPEND CMAKE_MODULE_PATH "${ZEEK_ROOT}/share/zeek/cmake")

include(ZeekPlugin)

# Protocol owners add implementation files only under src/<protocol>/.  The
# shared build discovers those files without requiring edits to this file.
file(GLOB XBITS_DB_PROTOCOL_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/postgresql/*.cc"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/mysql/*.cc"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/redis/*.cc"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/tds/*.cc"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/tns/*.cc")

set(XBITS_DB_COMMON_SOURCES
    src/Plugin.cc
    src/common/observation.cc
    src/analyzer/decoder.cc
    src/analyzer/registry.cc
    src/log/emitter.cc)

zeek_plugin_begin(xbits db)
zeek_plugin_cc(${XBITS_DB_COMMON_SOURCES} ${XBITS_DB_PROTOCOL_SOURCES})
zeek_plugin_scripts(scripts/__load__.zeek scripts/__preload__.zeek)
zeek_plugin_dist_files(VERSION)
zeek_plugin_end()

include(CTest)
if (BUILD_TESTING)
    add_executable(xbits_db_interface_test
        tests/interface_contract_test.cc
        src/common/observation.cc
        src/analyzer/decoder.cc
        src/analyzer/registry.cc
        src/log/emitter.cc)
    target_compile_features(xbits_db_interface_test PRIVATE cxx_std_20)
    target_include_directories(xbits_db_interface_test PRIVATE src)
    add_test(NAME xbits_db_interface_test COMMAND xbits_db_interface_test)
endif()
