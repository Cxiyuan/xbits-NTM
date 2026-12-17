cmake_minimum_required(VERSION 3.15 FATAL_ERROR)

project(ZeekPlugin_XbitsDb LANGUAGES CXX)

option(XBITS_DB_STANDALONE
    "Build the shared C++ runtime and tests without a Zeek installation" OFF)

if (NOT XBITS_DB_STANDALONE)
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
endif()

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
    src/common/field_catalog.cc
    src/common/sha256.cc
    src/common/unicode.cc
    src/common/algorithms.cc
    src/common/session.cc
    src/common/tls_state_machine.cc
    src/analyzer/decoder.cc
    src/analyzer/registry.cc
    src/analyzer/session_runtime.cc
    src/analyzer/session_analyzer.cc
    src/transport/tcp_header.cc
    src/transport/tcp_causal_reassembler.cc
    src/log/emitter.cc
    src/log/zeek_log_sink.cc)

if (NOT XBITS_DB_STANDALONE)
    zeek_plugin_begin(xbits db)
    zeek_plugin_cc(${XBITS_DB_COMMON_SOURCES} ${XBITS_DB_PROTOCOL_SOURCES})
    zeek_plugin_bif(src/xbits_db.bif)
    zeek_plugin_scripts(scripts/__load__.zeek scripts/__preload__.zeek)
    zeek_plugin_dist_files(VERSION)
    zeek_plugin_end()
endif()

include(CTest)
if (BUILD_TESTING)
    add_executable(xbits_db_interface_test
        tests/interface_contract_test.cc
        src/common/observation.cc
        src/common/field_catalog.cc
        src/common/sha256.cc
        src/common/unicode.cc
        src/common/algorithms.cc
        src/common/session.cc
        src/common/tls_state_machine.cc
        src/analyzer/decoder.cc
        src/analyzer/registry.cc
        src/transport/tcp_causal_reassembler.cc
        src/log/emitter.cc)
    target_compile_features(xbits_db_interface_test PRIVATE cxx_std_20)
    target_include_directories(xbits_db_interface_test PRIVATE src)
    add_test(NAME xbits_db_interface_test COMMAND xbits_db_interface_test)

    add_executable(xbits_db_shared_runtime_test
        tests/shared_runtime_test.cc
        src/common/observation.cc
        src/common/field_catalog.cc
        src/common/sha256.cc
        src/common/unicode.cc
        src/common/algorithms.cc
        src/common/session.cc
        src/common/tls_state_machine.cc
        src/transport/tcp_causal_reassembler.cc)
    target_compile_features(xbits_db_shared_runtime_test PRIVATE cxx_std_20)
    target_include_directories(xbits_db_shared_runtime_test PRIVATE src)
    add_test(NAME xbits_db_shared_runtime_test COMMAND xbits_db_shared_runtime_test)

    add_executable(xbits_db_tls_state_machine_test
        tests/tls_state_machine_test.cc
        src/common/tls_state_machine.cc)
    target_compile_features(xbits_db_tls_state_machine_test PRIVATE cxx_std_20)
    target_include_directories(xbits_db_tls_state_machine_test PRIVATE src)
    add_test(NAME xbits_db_tls_state_machine_test COMMAND xbits_db_tls_state_machine_test)

    # Explicit local replay tool for restricted real captures.  It intentionally
    # has no CTest registration or embedded host path: the caller supplies the
    # pcap path, ports, prefix lengths and expected TLS snapshot.
    add_executable(xbits_db_tls_pcap_replay
        tools/tls_pcap_replay.cc
        src/common/tls_state_machine.cc
        src/transport/tcp_causal_reassembler.cc)
    target_compile_features(xbits_db_tls_pcap_replay PRIVATE cxx_std_20)
    target_include_directories(xbits_db_tls_pcap_replay PRIVATE src)

    add_executable(xbits_db_emitter_test
        tests/emitter_test.cc
        src/common/observation.cc
        src/common/field_catalog.cc
        src/common/sha256.cc
        src/common/unicode.cc
        src/common/algorithms.cc
        src/common/session.cc
        src/common/tls_state_machine.cc
        src/log/emitter.cc)
    target_compile_features(xbits_db_emitter_test PRIVATE cxx_std_20)
    target_include_directories(xbits_db_emitter_test PRIVATE src)
    add_test(NAME xbits_db_emitter_test COMMAND xbits_db_emitter_test)

    add_executable(xbits_db_session_runtime_test
        tests/session_runtime_test.cc
        src/common/observation.cc
        src/common/field_catalog.cc
        src/common/sha256.cc
        src/common/unicode.cc
        src/common/algorithms.cc
        src/common/session.cc
        src/analyzer/session_runtime.cc
        src/transport/tcp_causal_reassembler.cc
        src/log/emitter.cc)
    target_compile_features(xbits_db_session_runtime_test PRIVATE cxx_std_20)
    target_include_directories(xbits_db_session_runtime_test PRIVATE src)
    add_test(NAME xbits_db_session_runtime_test COMMAND xbits_db_session_runtime_test)

    add_executable(xbits_db_tcp_header_test
        tests/tcp_header_test.cc
        src/transport/tcp_header.cc)
    target_compile_features(xbits_db_tcp_header_test PRIVATE cxx_std_20)
    target_include_directories(xbits_db_tcp_header_test PRIVATE src)
    add_test(NAME xbits_db_tcp_header_test COMMAND xbits_db_tcp_header_test)

    if (NOT XBITS_DB_STANDALONE)
        add_test(
            NAME xbits_db_script_contract_test
            COMMAND ${CMAKE_COMMAND} -E env
                    "ZEEK_PLUGIN_PATH=${CMAKE_BINARY_DIR}"
                    "${ZEEK_ROOT}/bin/zeek"
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/scripts_contract_test.zeek")
        set_tests_properties(xbits_db_script_contract_test PROPERTIES
            PASS_REGULAR_EXPRESSION "xbits-db-script-contract: PASS")
    endif()
endif()
