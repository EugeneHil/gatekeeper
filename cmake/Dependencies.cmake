# Third-party dependencies. See docs/adr/0003-test-framework.md (GoogleTest),
# docs/adr/0004-json-library.md (nlohmann_json) and
# docs/adr/0005-sqlite-persistence.md (SQLite) before changing pins or sources.
# OpenSSL 3 comes from ADR 0007 (accepted 2026-12-27): the panel's TLS.
include_guard(GLOBAL)

include(FetchContent)

# OpenSSL 3 for the panel's TLS (ADR 0007). Homebrew keeps openssl@3 keg-only
# and may also carry OpenSSL 4, so an Apple host is pointed at the brew prefix
# before the search; a version 4 hit is refused. Windows gets it from the
# vcpkg manifest, Linux from the distribution's libssl-dev.
if(NOT DEFINED OPENSSL_ROOT_DIR AND APPLE)
    execute_process(
        COMMAND brew --prefix openssl@3
        OUTPUT_VARIABLE _gatekeeper_brew_openssl
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET
        RESULT_VARIABLE _gatekeeper_brew_result
    )
    if(_gatekeeper_brew_result EQUAL 0 AND EXISTS "${_gatekeeper_brew_openssl}")
        set(OPENSSL_ROOT_DIR "${_gatekeeper_brew_openssl}" CACHE PATH "OpenSSL 3 prefix from Homebrew")
    endif()
endif()

if(DEFINED OPENSSL_ROOT_DIR AND NOT DEFINED OPENSSL_INCLUDE_DIR)
    # The Homebrew prefix may carry headers of an unversioned "openssl"
    # formula (OpenSSL 4 on hosts that have it), which the plain prefix
    # search would mix with the OpenSSL 3 libraries. Pin the headers to the
    # same root ADR 0007 pins the libraries to.
    set(OPENSSL_INCLUDE_DIR "${OPENSSL_ROOT_DIR}/include" CACHE PATH "OpenSSL headers pinned to OPENSSL_ROOT_DIR")
endif()

find_package(OpenSSL 3 REQUIRED)
if(OPENSSL_VERSION VERSION_GREATER_EQUAL 4)
    message(FATAL_ERROR
        "OpenSSL ${OPENSSL_VERSION} found; ADR 0007 pins OpenSSL 3.x. "
        "Point OPENSSL_ROOT_DIR at an OpenSSL 3 prefix.")
endif()

set(FETCHCONTENT_QUIET OFF)

set(JSON_BuildTests OFF CACHE BOOL "" FORCE)
set(JSON_Install OFF CACHE BOOL "" FORCE)
FetchContent_Declare(
    nlohmann_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG v3.12.0
    GIT_SHALLOW TRUE
    SYSTEM
)

# The SQLite amalgamation, pinned by archive hash; see ADR 0005 for why it
# does not come through vcpkg.
FetchContent_Declare(
    sqlite3
    URL https://www.sqlite.org/2025/sqlite-amalgamation-3500400.zip
    URL_HASH SHA256=1d3049dd0f830a025a53105fc79fd2ab9431aea99e137809d064d8ee8356b032
)

if(GATEKEEPER_BUILD_TESTS)
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    FetchContent_Declare(
        googletest
        GIT_REPOSITORY https://github.com/google/googletest.git
        GIT_TAG v1.17.0
        GIT_SHALLOW TRUE
        SYSTEM
    )
endif()

FetchContent_MakeAvailable(nlohmann_json sqlite3)
if(NOT TARGET gatekeeper_sqlite3)
    add_library(gatekeeper_sqlite3 STATIC "${sqlite3_SOURCE_DIR}/sqlite3.c")
    # SYSTEM keeps third-party warnings out of the gatekeeper targets.
    target_include_directories(gatekeeper_sqlite3 SYSTEM PUBLIC "${sqlite3_SOURCE_DIR}")
    target_compile_definitions(gatekeeper_sqlite3 PRIVATE
        SQLITE_OMIT_LOAD_EXTENSION
        SQLITE_OMIT_DEPRECATED
        SQLITE_THREADSAFE=1
        SQLITE_DEFAULT_FOREIGN_KEYS=1
    )
    if(MSVC)
        target_compile_options(gatekeeper_sqlite3 PRIVATE /W0)
    else()
        target_compile_options(gatekeeper_sqlite3 PRIVATE -w)
    endif()
endif()

if(GATEKEEPER_BUILD_TESTS)
    FetchContent_MakeAvailable(googletest)
endif()
