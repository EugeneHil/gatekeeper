cmake_minimum_required(VERSION 3.25)
# C is enabled for the SQLite amalgamation; see docs/adr/0005-sqlite-persistence.md.
project(gatekeeper VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(GATEKEEPER_BUILD_TESTS "Build gatekeeper tests" ${PROJECT_IS_TOP_LEVEL})

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(Warnings)
include(Dependencies)

set(GATEKEEPER_SOURCES
    src/audit_log.cpp
    src/conf_template.cpp
    src/dns_probe.cpp
    src/fs_util.cpp
    src/panel_http.cpp
    src/panel_password.cpp
    src/panel_server.cpp
    src/panel_session.cpp
    src/panel_tls.cpp
    src/policy.cpp
    src/peer_source.cpp
    src/peer_views.cpp
    src/policy_store.cpp
    src/process.cpp
    src/resolver_activation.cpp
    src/resolver_config.cpp
    src/resolver_manager.cpp
    src/rpz_render.cpp
    src/stats_sampler.cpp
    src/server.cpp
    src/service_config.cpp
    src/store.cpp
)

add_library(gatekeeper_lib STATIC ${GATEKEEPER_SOURCES})
target_include_directories(gatekeeper_lib PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_compile_features(gatekeeper_lib PUBLIC cxx_std_17)
target_link_libraries(gatekeeper_lib PUBLIC nlohmann_json::nlohmann_json gatekeeper_sqlite3
    OpenSSL::SSL OpenSSL::Crypto PRIVATE gatekeeper_warnings)

add_executable(gatekeeper src/main.cpp)
target_include_directories(gatekeeper PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(gatekeeper PRIVATE gatekeeper_lib gatekeeper_warnings)

if(GATEKEEPER_BUILD_TESTS)
    enable_testing()
    include(GoogleTest)
    file(GLOB_RECURSE TEST_SOURCES CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/*_test.cpp")
    add_executable(gatekeeper_tests ${TEST_SOURCES})
    target_include_directories(gatekeeper_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(gatekeeper_tests PRIVATE gatekeeper_lib gatekeeper_warnings GTest::gtest_main)
    gtest_discover_tests(gatekeeper_tests DISCOVERY_TIMEOUT 60 PROPERTIES TIMEOUT 20)
endif()
