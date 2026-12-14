cmake_minimum_required(VERSION 3.15 FATAL_ERROR)

# Draft skeleton for xbits-logwriter. NOT required to compile yet.
# TODO(impl): build against the installed Zeek 9.0.2 tree under /opt/xbits/zeek,
# assert `zeek-config --version` == 9.0.2 before compiling, then install the
# plugin package under /opt/xbits/zeek/lib/zeek/plugins/xbits-logwriter.
project(ZeekPlugin_XbitsLogWriter LANGUAGES CXX)

if (NOT ZEEK_DIST)
    if (DEFINED ENV{ZEEK_ROOT})
        set(ZEEK_DIST "$ENV{ZEEK_ROOT}")
    else()
        set(ZEEK_DIST "/opt/xbits/zeek")
    endif()
endif()

set(CMAKE_MODULE_PATH ${ZEEK_DIST}/cmake ${ZEEK_DIST}/share/zeek/cmake ${CMAKE_MODULE_PATH})

# TODO(impl): uncomment when wiring the real Zeek 9.0.2 build chain.
# include(ZeekPlugin)
# zeek_plugin_begin(Xbits LogWriter)
# zeek_plugin_cc(src/Plugin.cc)
# zeek_plugin_cc(src/Config.cc)
# zeek_plugin_cc(src/XbitsLogWriter.cc)
# zeek_plugin_scripts(scripts/__load__.zeek scripts/__preload__.zeek)
# zeek_plugin_end()

message(STATUS "xbits-logwriter: draft skeleton only; build wiring TODO(impl)")
