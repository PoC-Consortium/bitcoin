# Copyright (c) 2026 The Bitcoin PoCX developers
# Distributed under the MIT software license; see COPYING.
# PoCX build of test_bitcoin-qt. Mirrors src/qt/test/CMakeLists.txt: reuses the
# original Qt cases, selects owned RPC/wallet expectations and adds native cases.

set(upstream_qt_test_dir ${PROJECT_SOURCE_DIR}/src/qt/test)

# Owned and reused headers have different directories; use AUTOMOC's defaults.
set(CMAKE_AUTOMOC_MOC_OPTIONS "")

add_executable(test_bitcoin-qt
  ${upstream_qt_test_dir}/apptests.cpp
  ${upstream_qt_test_dir}/optiontests.cpp
  rpcnestedtests.cpp
  ${upstream_qt_test_dir}/rpcnestedtests.h
  test_main.cpp
  pocxuritests.cpp
  pocxuritests.h
  ${upstream_qt_test_dir}/uritests.cpp
  ${upstream_qt_test_dir}/util.cpp
  ${PROJECT_SOURCE_DIR}/src/init/bitcoin-qt.cpp
)

add_windows_application_manifest(test_bitcoin-qt)

target_link_libraries(test_bitcoin-qt
  core_interface
  bitcoinqt
  test_util
  bitcoin_node
  Boost::headers
  Qt6::Test
)

import_plugins(test_bitcoin-qt)

if(ENABLE_WALLET)
  target_sources(test_bitcoin-qt
    PRIVATE
      ${upstream_qt_test_dir}/addressbooktests.cpp
      wallettests.cpp
      ${upstream_qt_test_dir}/wallettests.h
      ${PROJECT_SOURCE_DIR}/src/wallet/test/wallet_test_fixture.cpp
  )
endif()

add_test(NAME test_bitcoin-qt
  COMMAND test_bitcoin-qt
)
if(WIN32 AND VCPKG_TARGET_TRIPLET)
  set(plugin_path "$<SHELL_PATH:$<PATH:GET_PARENT_PATH,$<PATH:GET_PARENT_PATH,$<TARGET_PROPERTY:Qt6::QWindowsIntegrationPlugin,LOCATION_$<CONFIG>>>>>")
  set_property(TEST test_bitcoin-qt APPEND PROPERTY
    ENVIRONMENT_MODIFICATION
      # On Windows, vcpkg configures Qt with `-opengl dynamic`, which makes
      # the "minimal" platform plugin unusable due to internal Qt bugs.
      QT_QPA_PLATFORM=set:windows
      QT_PLUGIN_PATH=set:${plugin_path}
  )
  unset(plugin_path)
endif()

install_binary_component(test_bitcoin-qt INTERNAL)
