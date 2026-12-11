cmake_minimum_required(VERSION 3.25)
project(gatekeeper VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(Warnings)
include(Dependencies)

# The policy library is added together with its first failing tests (Guardian TDD).
add_executable(gatekeeper src/main.cpp)
target_include_directories(gatekeeper PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(gatekeeper PRIVATE gatekeeper_warnings)
