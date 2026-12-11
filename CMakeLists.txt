cmake_minimum_required(VERSION 3.16)
project(who-locks LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(WHO_LOCKS_STATIC_CRT "link static MSVC runtime (/MT) for standalone binary" OFF)
option(WHO_LOCKS_BUILD_TESTS "build integration tests" ON)

add_library(who_locks_core INTERFACE)
target_include_directories(who_locks_core INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_link_libraries(who_locks_core INTERFACE rstrtmgr iphlpapi ws2_32)

add_executable(who-locks src/main.cpp)
target_link_libraries(who-locks PRIVATE who_locks_core)

if(MSVC)
    target_compile_options(who-locks PRIVATE /W4)
    if(WHO_LOCKS_STATIC_CRT)
        set_property(TARGET who-locks PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    endif()
else()
    target_compile_options(who-locks PRIVATE -Wall -Wextra)
endif()

if(WHO_LOCKS_BUILD_TESTS)
    add_executable(who_locks_tests tests/main.cpp)
    target_link_libraries(who_locks_tests PRIVATE who_locks_core)
    if(MSVC)
        target_compile_options(who_locks_tests PRIVATE /W4)
    else()
        target_compile_options(who_locks_tests PRIVATE -Wall -Wextra)
    endif()
endif()
