cmake_minimum_required(VERSION 3.16)
project(l4lb VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

find_package(Threads REQUIRED)

add_library(l4lb_core STATIC
    src/types.cpp
    src/logger.cpp
    src/cidr.cpp
    src/proxy_proto.cpp
    src/config.cpp
    src/metrics.cpp
    src/upstream.cpp
    src/balancer.cpp
    src/health_checker.cpp
    src/event_loop.cpp
    src/admin_server.cpp
    src/proxy.cpp
)

target_include_directories(l4lb_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_options(l4lb_core
    PUBLIC
        -Wall
        -Wextra
        -Wpedantic
)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_compile_options(l4lb_core
        PUBLIC
            -fstack-protector-strong
            $<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=3>
    )
    target_link_options(l4lb_core
        PUBLIC
            -Wl,-z,relro
            -Wl,-z,now
            -Wl,-z,noexecstack
    )
endif()

target_link_libraries(l4lb_core
    PUBLIC
        Threads::Threads
)

add_executable(l4lb
    src/main.cpp
)

target_link_libraries(l4lb
    PRIVATE
        l4lb_core
)

enable_testing()

option(L4LB_BUILD_TESTS "Build l4lb unit and integration tests" ON)
if(L4LB_BUILD_TESTS)
    add_executable(l4lb_tests
        tests/test_main.cpp
        tests/test_unit.cpp
        tests/test_integration.cpp
    )

    target_link_libraries(l4lb_tests
        PRIVATE
            l4lb_core
    )

    add_test(NAME l4lb_tests COMMAND l4lb_tests)
endif()
