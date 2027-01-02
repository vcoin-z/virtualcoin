# Copyright (c) 2023-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

function(generate_setup_nsi)
  set(abs_top_srcdir ${PROJECT_SOURCE_DIR})
  set(abs_top_builddir ${PROJECT_BINARY_DIR})
  set(CLIENT_URL "${PROJECT_HOMEPAGE_URL}")
  set(CLIENT_TARNAME "virtualcoin")
  set(VIRTUALCOIN_WRAPPER_NAME "virtualcoin")
  set(VIRTUALCOIN_GUI_NAME "virtualcoin-qt")
  set(VIRTUALCOIN_DAEMON_NAME "virtualcoind")
  set(VIRTUALCOIN_CLI_NAME "virtualcoin-cli")
  set(VIRTUALCOIN_TX_NAME "virtualcoin-tx")
  set(VIRTUALCOIN_WALLET_TOOL_NAME "virtualcoin-wallet")
  set(VIRTUALCOIN_TEST_NAME "test_virtualcoin")
  set(EXEEXT ${CMAKE_EXECUTABLE_SUFFIX})
  configure_file(${PROJECT_SOURCE_DIR}/share/setup.nsi.in ${PROJECT_BINARY_DIR}/virtualcoin-win64-setup.nsi USE_SOURCE_PERMISSIONS @ONLY)
endfunction()
