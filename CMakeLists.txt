# Copyright (c) 2026 MariaDB Foundation
# Copyright (c) 2026 Frederic Descamps
# SPDX-License-Identifier: GPL-2.0-only

CMAKE_MINIMUM_REQUIRED(VERSION 3.12)

PROJECT(marina)

SET(PLUGIN_NAME "marina")
SET(PLUGIN_AUTHOR "lefred")
SET(PLUGIN_VERSION "0.3.0")
SET(PLUGIN_HEX_VERSION "0x0003")
SET(PLUGIN_DESCRIPTION "Standalone Marina signed-catalog service")
SET(PLUGIN_LICENSE "PLUGIN_LICENSE_GPL")
SET(PLUGIN_MATURITY "MariaDB_PLUGIN_MATURITY_BETA")

OPTION(MARINA_DEBUG_INFO "Include debug information in the Marina plugin" OFF)

INCLUDE(CheckIncludeFile)

SET(marina_default_key "")
IF(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/keys/marina.pub")
  SET(marina_default_key "${CMAKE_CURRENT_SOURCE_DIR}/keys/marina.pub")
ENDIF()
SET(MARINA_BUILTIN_KEY_FILE "${marina_default_key}" CACHE FILEPATH
  "Minisign public key built into Marina as the MariaDB catalog key")

FIND_PACKAGE(CURL REQUIRED)
FIND_PACKAGE(LibArchive REQUIRED)

SET(MARINA_CRYPTO_BACKEND "AUTO" CACHE STRING
  "Crypto backend: AUTO, OPENSSL, or WOLFSSL")
SET_PROPERTY(CACHE MARINA_CRYPTO_BACKEND PROPERTY STRINGS AUTO OPENSSL WOLFSSL)

IF(MARINA_CRYPTO_BACKEND STREQUAL "AUTO")
  SET(MARINA_USE_WOLFSSL OFF)
  IF(EXISTS "${CMAKE_BINARY_DIR}/include/my_config.h")
    FILE(READ "${CMAKE_BINARY_DIR}/include/my_config.h" MARINA_MY_CONFIG)
    IF(MARINA_MY_CONFIG MATCHES "#define[ \t]+HAVE_WOLFSSL([ \t]|$)")
      SET(MARINA_USE_WOLFSSL ON)
    ENDIF()
  ENDIF()
  IF(DEFINED SSL_DEFINES AND SSL_DEFINES MATCHES "HAVE_WOLFSSL")
    SET(MARINA_USE_WOLFSSL ON)
  ENDIF()
ELSEIF(MARINA_CRYPTO_BACKEND STREQUAL "WOLFSSL")
  SET(MARINA_USE_WOLFSSL ON)
ELSEIF(MARINA_CRYPTO_BACKEND STREQUAL "OPENSSL")
  SET(MARINA_USE_WOLFSSL OFF)
ELSE()
  MESSAGE(FATAL_ERROR "MARINA_CRYPTO_BACKEND must be AUTO, OPENSSL, or WOLFSSL")
ENDIF()

IF(MARINA_USE_WOLFSSL)
  # Use the server's wolfSSL settings to expose the configured algorithms.
  ADD_DEFINITIONS(${SSL_DEFINES})
  IF(EXISTS "${CMAKE_BINARY_DIR}/extra/wolfssl/user_settings.h")
    INCLUDE_DIRECTORIES("${CMAKE_BINARY_DIR}/extra/wolfssl")
  ENDIF()
  SET(MARINA_CRYPTO_SOURCES marina_crypto_wolfssl.cc)
  IF(EXISTS "${CMAKE_SOURCE_DIR}/extra/wolfssl/wolfssl/wolfcrypt/src/blake2b.c")
    # MariaDB's bundled wolfSSL configuration does not build BLAKE2b into
    # libwolfssl, although the catalog signature format requires it.
    ADD_DEFINITIONS(-DHAVE_BLAKE2 -DHAVE_BLAKE2B)
    LIST(APPEND MARINA_CRYPTO_SOURCES
      "${CMAKE_SOURCE_DIR}/extra/wolfssl/wolfssl/wolfcrypt/src/blake2b.c")
  ENDIF()
  SET(MARINA_WOLFSSL_HAS_ED25519 OFF)
  IF(EXISTS "${CMAKE_BINARY_DIR}/extra/wolfssl/user_settings.h")
    FILE(READ "${CMAKE_BINARY_DIR}/extra/wolfssl/user_settings.h"
      MARINA_WOLFSSL_SETTINGS)
    IF(MARINA_WOLFSSL_SETTINGS MATCHES "#define[ \t]+HAVE_ED25519([ \t\r\n]|$)")
      SET(MARINA_WOLFSSL_HAS_ED25519 ON)
    ENDIF()
  ENDIF()
  SET(MARINA_WOLFCRYPT_SRCDIR
    "${CMAKE_SOURCE_DIR}/extra/wolfssl/wolfssl/wolfcrypt/src")
  IF(NOT MARINA_WOLFSSL_HAS_ED25519 AND
     EXISTS "${MARINA_WOLFCRYPT_SRCDIR}/ed25519.c")
    # Older server builds omit Ed25519; compile its portable C implementation.
    # Disable the assembly path because these builds do not assemble its helpers.
    ADD_DEFINITIONS(-DHAVE_ED25519 -DNO_CURVED25519_X64)
    LIST(APPEND MARINA_CRYPTO_SOURCES
      "${MARINA_WOLFCRYPT_SRCDIR}/ed25519.c"
      "${MARINA_WOLFCRYPT_SRCDIR}/fe_operations.c"
      "${MARINA_WOLFCRYPT_SRCDIR}/ge_operations.c")
  ENDIF()
  IF(TARGET wolfssl)
    SET(MARINA_CRYPTO_LIBRARY wolfssl)
  ELSEIF(SSL_LIBRARIES)
    SET(MARINA_CRYPTO_LIBRARY ${SSL_LIBRARIES})
  ELSE()
    MESSAGE(FATAL_ERROR "WolfSSL selected but no MariaDB wolfSSL library is available")
  ENDIF()
ELSE()
  FIND_PACKAGE(OpenSSL REQUIRED COMPONENTS Crypto)
  SET(MARINA_CRYPTO_SOURCES marina_crypto_openssl.cc)
  SET(MARINA_CRYPTO_LIBRARY OpenSSL::Crypto)
ENDIF()

INCLUDE(CheckSymbolExists)
SET(CMAKE_REQUIRED_DEFINITIONS -D_GNU_SOURCE)
CHECK_SYMBOL_EXISTS(posix_spawn_file_actions_addclosefrom_np spawn.h
  HAVE_POSIX_SPAWN_FILE_ACTIONS_ADDCLOSEFROM_NP)
UNSET(CMAKE_REQUIRED_DEFINITIONS)
IF(HAVE_POSIX_SPAWN_FILE_ACTIONS_ADDCLOSEFROM_NP)
  ADD_DEFINITIONS(-DHAVE_POSIX_SPAWN_FILE_ACTIONS_ADDCLOSEFROM_NP)
ENDIF()

# The MariaDB catalog key, built into the plugin and marina_tool (see
# repo_builtin_key() in marina_repositories.h): a Minisign public key file.
# Without it, every [marina:NAME] section names its trusted_key_file.
SET(MARINA_BUILTIN_KEY_FILE "" CACHE FILEPATH
  "Minisign public key built into Marina as the MariaDB catalog key")
IF(MARINA_BUILTIN_KEY_FILE)
  FILE(STRINGS "${MARINA_BUILTIN_KEY_FILE}" marina_builtin_key
    REGEX "^RW[A-Za-z0-9+/]+$")
  STRING(LENGTH "${marina_builtin_key}" marina_builtin_key_length)
  IF(NOT marina_builtin_key_length EQUAL 56)
    MESSAGE(FATAL_ERROR
      "${MARINA_BUILTIN_KEY_FILE} is not a Minisign public key")
  ENDIF()
  ADD_DEFINITIONS("-DMARINA_BUILTIN_KEY=\"${marina_builtin_key}\"")
ENDIF()

SET(MARINA_PLUGIN_SOURCES marina.cc ${MARINA_CRYPTO_SOURCES})
SET(MARINA_PLUGIN_LIBRARIES
  CURL::libcurl ${MARINA_CRYPTO_LIBRARY})

# Prefer Foundry; QUIET lets older servers use MYSQL_ADD_PLUGIN.
# Inside a server source tree, build with the tree, even when the
# MariaDB-devel package (the Foundry's mariadb-plugin) is installed too.
IF(NOT COMMAND MYSQL_ADD_PLUGIN)
  FIND_PACKAGE(mariadb-plugin QUIET)
ENDIF()

IF(COMMAND MARIADB_ADD_PLUGIN)
  MESSAGE(STATUS "Building marina using MARIADB_ADD_PLUGIN")

  MARIADB_ADD_PLUGIN(marina ${MARINA_PLUGIN_SOURCES}
    MODULE_ONLY
    RECOMPILE_FOR_EMBEDDED
    AUTHOR "${PLUGIN_AUTHOR}"
    VERSION "${PLUGIN_VERSION}"
    DESCRIPTION "${PLUGIN_DESCRIPTION}"
    CONFIG "${CMAKE_CURRENT_SOURCE_DIR}/${PLUGIN_NAME}.cnf"
    LINK_LIBRARIES ${MARINA_PLUGIN_LIBRARIES})
ELSEIF(COMMAND MYSQL_ADD_PLUGIN)
  MESSAGE(STATUS "Building marina using legacy MYSQL_ADD_PLUGIN")

  MYSQL_ADD_PLUGIN(marina ${MARINA_PLUGIN_SOURCES}
    MODULE_ONLY
    RECOMPILE_FOR_EMBEDDED
    LINK_LIBRARIES ${MARINA_PLUGIN_LIBRARIES})

  # Legacy builds need the metadata definitions that Foundry supplies.
  IF(TARGET marina)
    TARGET_COMPILE_DEFINITIONS(marina PRIVATE
      PLUGIN_AUTHOR="${PLUGIN_AUTHOR}"
      PLUGIN_DESCRIPTION="${PLUGIN_DESCRIPTION}"
      PLUGIN_VERSION="${PLUGIN_VERSION}"
      PLUGIN_HEX_VERSION=${PLUGIN_HEX_VERSION}
      PLUGIN_MATURITY=${PLUGIN_MATURITY}
      PLUGIN_LICENSE=${PLUGIN_LICENSE})
  ENDIF()
ELSE()
  MESSAGE(FATAL_ERROR
    "Cannot build marina: neither MARIADB_ADD_PLUGIN nor "
    "MYSQL_ADD_PLUGIN is available.")
ENDIF()

# marina_tool writes into the plugin directory for the plugin, which cannot:
# installed set-user-ID root in <plugin_dir>/marina_tool_dir, a directory
# only the server's user may enter, like auth_pam_tool. See the README.
# marina_agent builds the same tool (its tool/ directory) when this plugin
# is not part of the build.
IF(TARGET marina AND NOT TARGET marina_tool)
  ADD_EXECUTABLE(marina_tool marina_tool.cc ${MARINA_CRYPTO_SOURCES})
  TARGET_LINK_LIBRARIES(marina_tool LibArchive::LibArchive
    ${MARINA_CRYPTO_LIBRARY})
  TARGET_COMPILE_DEFINITIONS(marina_tool PRIVATE _GNU_SOURCE
    MARINA_TOOL_FLAVOR="mariadb")
  IF(CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang|AppleClang)$")
    # marina_repositories.h is shared with the plugins; the tool uses part of it.
    TARGET_COMPILE_OPTIONS(marina_tool PRIVATE -Wno-unused-function)
  ENDIF()
  IF(INSTALL_PLUGINDIR)
    INSTALL(TARGETS marina_tool
      DESTINATION ${INSTALL_PLUGINDIR}/marina_tool_dir COMPONENT Server)
    IF(CMAKE_VERSION VERSION_LESS 3.10.0)
      SET(marina_user mysql)
    ELSE()
      SET(marina_user "%{mysqld_user}")
    ENDIF()
    # %dir: an %attr on a directory entry would cover the tool in it too.
    SET(marina_tool_filelist
        "%attr(700,${marina_user},-) %dir ${INSTALL_PLUGINDIRABS}/marina_tool_dir"
        "%attr(4755,root,-) ${INSTALL_PLUGINDIRABS}/marina_tool_dir/marina_tool")
    IF(mariadb-plugin_FOUND)
      # A Foundry build makes one package, without components, and has no
      # %{mysqld_user} macro.
      STRING(REPLACE "%{mysqld_user}" mysql marina_tool_filelist
        "${marina_tool_filelist}")
      SET(CPACK_RPM_USER_FILELIST ${marina_tool_filelist})
      # CPack DEB has no %attr: every file in a .deb is root-owned, with the
      # modes of the staged tree. Set the owner and modes in postinst, on
      # every configure, as MariaDB's own .deb does for auth_pam_tool_dir.
      # mariadb-server (a Depends) has created the mysql user by then.
      SET(marina_postinst "${CMAKE_CURRENT_BINARY_DIR}/deb/postinst")
      FILE(WRITE "${marina_postinst}"
        "#!/bin/sh\n"
        "set -e\n"
        "if [ \"$1\" = configure ]; then\n"
        "  d='${INSTALL_PLUGINDIRABS}/marina_tool_dir'\n"
        "  chown mysql:root \"$d\"\n"
        "  chmod 0700 \"$d\"\n"
        "  chown root:root \"$d/marina_tool\"\n"
        "  chmod 4755 \"$d/marina_tool\"\n"
        "fi\n"
        "exit 0\n")
      LIST(APPEND CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA "${marina_postinst}")
      # Gives the maintainer scripts mode 0755 in the control archive.
      SET(CPACK_DEBIAN_PACKAGE_CONTROL_STRICT_PERMISSION TRUE)
    ELSE()
      SET(CPACK_RPM_server_USER_FILELIST ${CPACK_RPM_server_USER_FILELIST}
          ${marina_tool_filelist} PARENT_SCOPE)
    ENDIF()
  ENDIF()

  # mariadb.service sets ProtectSystem=full, which makes /usr and /etc
  # read-only for the server and the tool it starts: ship a drop-in that lets
  # them write in the plugin directory and in the server's configuration
  # directory, where builds put their .cnf files. File ownership still keeps
  # the server's user out. A leading '-' keeps the unit starting if a
  # directory is missing.
  IF(INSTALL_SYSTEMD_UNITDIR AND INSTALL_PLUGINDIRABS)
    SET(marina_rw_paths "-${INSTALL_PLUGINDIRABS}")
    IF(INSTALL_SYSCONF2DIR MATCHES "^/")
      STRING(APPEND marina_rw_paths " -${INSTALL_SYSCONF2DIR}")
    ENDIF()
    SET(marina_dropin "${CMAKE_CURRENT_BINARY_DIR}/marina-systemd.conf")
    FILE(WRITE "${marina_dropin}"
      "# Installed by the Marina plugin: marina_tool installs plugins in these\n"
      "# directories, which ProtectSystem=full makes read-only.\n"
      "[Service]\n"
      "ReadWritePaths=${marina_rw_paths}\n")
    FOREACH(unit mariadb.service mariadb@.service)
      INSTALL(FILES "${marina_dropin}"
        DESTINATION "${INSTALL_SYSTEMD_UNITDIR}/${unit}.d"
        RENAME marina.conf COMPONENT Server)
    ENDFOREACH()
    # Leave the systemd directories to the systemd package.
    LIST(APPEND CPACK_RPM_EXCLUDE_FROM_AUTO_FILELIST_ADDITION
      /usr/lib/systemd /usr/lib/systemd/system)
  ENDIF()
ENDIF()

IF(TARGET marina AND TARGET marina_tool)
  ADD_DEPENDENCIES(marina marina_tool)
ENDIF()

# Server builds may use RelWithDebInfo. Override inherited debug flags for this
# plugin unless explicitly requested with -DMARINA_DEBUG_INFO=ON.
IF(TARGET marina AND NOT MARINA_DEBUG_INFO AND
   CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang|AppleClang)$")
  TARGET_COMPILE_OPTIONS(marina PRIVATE -g0)
ENDIF()

INCLUDE(CPack)
