cmake_minimum_required(VERSION 3.15 FATAL_ERROR)

project(ZeekPlugin_XbitsLogWriter LANGUAGES CXX)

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
    message(FATAL_ERROR "xbits-logwriter requires Zeek 9.0.2, got '${ZEEK_CONFIG_VERSION}'")
endif()

list(PREPEND CMAKE_PREFIX_PATH "${ZEEK_ROOT}")
list(PREPEND CMAKE_MODULE_PATH "${ZEEK_ROOT}/share/zeek/cmake")

include(ZeekPlugin)

zeek_plugin_begin(xbits logwriter)
zeek_plugin_cc(src/Plugin.cc)
zeek_plugin_cc(src/Config.cc)
zeek_plugin_cc(src/XbitsLogWriter.cc)
zeek_plugin_cc(src/RawHttpTap.cc)
zeek_plugin_scripts(scripts/__load__.zeek scripts/__preload__.zeek)
zeek_plugin_dist_files(VERSION)
zeek_plugin_end()
