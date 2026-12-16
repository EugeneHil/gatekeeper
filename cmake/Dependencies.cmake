# Third-party dependencies. See docs/adr/0003-test-framework.md (GoogleTest),
# docs/adr/0004-json-library.md (nlohmann_json) and
# docs/adr/0005-sqlite-persistence.md (SQLite) before changing pins or sources.
include_guard(GLOBAL)

include(FetchContent)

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
