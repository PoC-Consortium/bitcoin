# Copyright (c) 2026 The Bitcoin PoCX developers
# Distributed under the MIT software license; see COPYING.
include(sources.cmake)
if(NOT POCX_TEST_SOURCES)
  message(FATAL_ERROR "Empty PoCX unit selection")
endif()
foreach(source IN LISTS POCX_TEST_SOURCES)
  if(NOT EXISTS "${source}")
    message(FATAL_ERROR "Missing PoCX unit source: ${source}")
  endif()
endforeach()
add_executable(test_pocx ${POCX_TEST_SOURCES})
target_link_libraries(test_pocx core_interface pocx_test_util bitcoin_cli bitcoin_node
  bitcoin_consensus minisketch secp256k1 Boost::headers libevent::extra
  $<TARGET_NAME_IF_EXISTS:USDT::headers>)
if(ENABLE_WALLET)
  target_link_libraries(test_pocx bitcoin_wallet)
endif()
if(ENABLE_IPC)
  target_link_libraries(test_pocx bitcoin_ipc_test bitcoin_ipc)
endif()
if(HAVE_AVX2)
  target_compile_definitions(test_pocx PRIVATE ENABLE_AVX2)
endif()
if(CMAKE_SYSTEM_PROCESSOR MATCHES "[xX]86_64|[aA][mM][dD]64")
  target_compile_definitions(test_pocx PRIVATE ENABLE_SSE2)
endif()
add_windows_application_manifest(test_pocx)
# Reuse data without maintaining copies; headers live only in the build tree.
foreach(data base58_encode_decode bip341_wallet_vectors blockfilters key_io_invalid
    key_io_valid script_tests sighash tx_invalid tx_valid real_proof_vectors)
  set(input "${PROJECT_SOURCE_DIR}/src/test/data/${data}.json")
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/data/${data}.json")
    set(input "${CMAKE_CURRENT_SOURCE_DIR}/data/${data}.json")
  endif()
  set(output "${CMAKE_CURRENT_BINARY_DIR}/data/${data}.json.h")
  add_custom_command(OUTPUT "${output}"
    COMMAND ${CMAKE_COMMAND} -DJSON_SOURCE_PATH=${input} -DHEADER_PATH=${output}
      -P ${PROJECT_SOURCE_DIR}/cmake/script/GenerateHeaderFromJson.cmake
    DEPENDS "${input}" ${PROJECT_SOURCE_DIR}/cmake/script/GenerateHeaderFromJson.cmake VERBATIM)
  target_sources(test_pocx PRIVATE "${output}")
endforeach()
set(input "${PROJECT_SOURCE_DIR}/src/test/data/asmap.raw")
set(output "${CMAKE_CURRENT_BINARY_DIR}/data/asmap.raw.h")
add_custom_command(OUTPUT "${output}"
  COMMAND ${CMAKE_COMMAND} -DRAW_SOURCE_PATH=${input} -DHEADER_PATH=${output}
    -DRAW_NAMESPACE=test::data -P ${PROJECT_SOURCE_DIR}/cmake/script/GenerateHeaderFromRaw.cmake
  DEPENDS "${input}" ${PROJECT_SOURCE_DIR}/cmake/script/GenerateHeaderFromRaw.cmake VERBATIM)
target_sources(test_pocx PRIVATE "${output}")
target_include_directories(test_pocx BEFORE PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/..")

# Register every Boost suite as its own CTest test, as src/test/CMakeLists.txt does for test_bitcoin.
foreach(source IN LISTS POCX_TEST_SOURCES)
  file(READ "${source}" source_content)
  string(REGEX
    MATCHALL "(BOOST_FIXTURE_TEST_SUITE|BOOST_AUTO_TEST_SUITE)\\(([A-Za-z0-9_]+)"
    suites "${source_content}"
  )
  list(TRANSFORM suites
    REPLACE "(BOOST_FIXTURE_TEST_SUITE|BOOST_AUTO_TEST_SUITE)\\(" ""
  )
  # The mock_process test suite does not contain unit tests.
  list(REMOVE_ITEM suites "mock_process")
  foreach(suite IN LISTS suites)
    add_test(NAME ${suite}
      COMMAND test_pocx --run_test=${suite} --catch_system_error=no --log_level=test_suite -- DEBUG_LOG_OUT
    )
    set_property(TEST ${suite} PROPERTY
      SKIP_REGULAR_EXPRESSION
        "no test cases matching filter"
        "skipping script_assets_test"
        "skipping total_ram"
    )
  endforeach()
endforeach()

install_binary_component(test_pocx INTERNAL)
