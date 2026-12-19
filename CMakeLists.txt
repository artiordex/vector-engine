# =============================================================================
# 파일명: CMakeLists.txt
# 경로: CMakeLists.txt
# 목적: C와 C++ 검색 엔진, 실행 예제, 성능 측정 프로그램과 테스트를 빌드함
# 작성자: AI전략팀
# 작성일: 2026-10-01
# 수정일: 2026-12-17
# =============================================================================

cmake_minimum_required(VERSION 3.20)
project(vector-engine
    VERSION 0.1.0
    DESCRIPTION "High-performance C++20 Vector Search & Similarity Engine"
    LANGUAGES C CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(ENABLE_AVX2 "Build AVX2/FMA kernels with runtime CPU dispatch" ON)
option(BUILD_TESTS "Build unit tests" ON)
option(BUILD_BENCHMARKS "Build benchmarks" ON)

if(MSVC)
    add_compile_options(/W4 /permissive-)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

set(CVE_HEADERS
    include/cve/c_api.h
    include/cve/common.hpp
    include/cve/distance.hpp
    include/cve/vector_store.hpp
    include/cve/index_flat.hpp
)
set(CVE_SOURCES
    src/distance.cpp
    src/vector_store.cpp
    src/index_flat.cpp
)

# 가속 명령은 전용 파일에만 적용해 지원하지 않는 CPU에서도 기본 계산을 실행할 수 있게 함
set(CVE_AVX2_ENABLED OFF)
if(ENABLE_AVX2 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86|x64|x86_64|AMD64|amd64|i.86)$")
    if(MSVC)
        set(CVE_AVX2_ENABLED ON)
        set_source_files_properties(src/distance_avx2.cpp PROPERTIES COMPILE_OPTIONS "/arch:AVX2")
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang|AppleClang")
        include(CheckCXXCompilerFlag)
        check_cxx_compiler_flag("-mavx2" CVE_COMPILER_HAS_MAVX2)
        check_cxx_compiler_flag("-mfma" CVE_COMPILER_HAS_MFMA)
        if(CVE_COMPILER_HAS_MAVX2 AND CVE_COMPILER_HAS_MFMA)
            set(CVE_AVX2_ENABLED ON)
            set_source_files_properties(src/distance_avx2.cpp PROPERTIES COMPILE_OPTIONS "-mavx2;-mfma")
        endif()
    endif()
endif()

if(CVE_AVX2_ENABLED)
    list(APPEND CVE_SOURCES src/distance_avx2.cpp)
    message(STATUS "AVX2/FMA kernels enabled; runtime CPU dispatch is active")
else()
    message(STATUS "Building portable scalar distance kernels")
endif()

find_package(Threads REQUIRED)

function(cve_configure_library target)
    target_include_directories(${target} PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    )
    target_link_libraries(${target} PUBLIC Threads::Threads)
endfunction()

source_group(TREE ${CMAKE_CURRENT_SOURCE_DIR} FILES ${CVE_HEADERS} ${CVE_SOURCES})

# C++ 앱에 직접 포함할 기본 엔진을 만듦
add_library(cve_core STATIC ${CVE_HEADERS} ${CVE_SOURCES})
cve_configure_library(cve_core)
target_compile_definitions(cve_core PUBLIC CVE_STATIC=1)
if(CVE_AVX2_ENABLED)
    target_compile_definitions(cve_core PUBLIC CVE_ENABLE_AVX2=1)
endif()

# Python 등에서 파일로 불러올 때는 C 함수까지 포함한 공유 라이브러리를 사용함
add_library(cve_shared SHARED ${CVE_HEADERS} ${CVE_SOURCES} src/c_api.cpp)
cve_configure_library(cve_shared)
if(CVE_AVX2_ENABLED)
    target_compile_definitions(cve_shared PRIVATE CVE_ENABLE_AVX2=1)
endif()
target_compile_definitions(cve_shared PRIVATE CVE_BUILD_SHARED=1)
target_compile_definitions(cve_shared INTERFACE CVE_USE_SHARED=1)
set_target_properties(cve_shared PROPERTIES OUTPUT_NAME cve_shared)

add_executable(cve_cli src/main.cpp)
target_link_libraries(cve_cli PRIVATE cve_core)

if(BUILD_TESTS)
    enable_testing()
    add_executable(cve_tests tests/test_main.cpp)
    target_link_libraries(cve_tests PRIVATE cve_core)
    add_test(NAME cve_unit_tests COMMAND cve_tests)

    add_executable(cve_c_api_tests tests/test_c_api.c)
    target_link_libraries(cve_c_api_tests PRIVATE cve_shared)
    add_test(NAME cve_c_api_tests COMMAND cve_c_api_tests)
endif()

if(BUILD_BENCHMARKS)
    add_executable(cve_benchmarks benchmarks/bench_main.cpp)
    target_link_libraries(cve_benchmarks PRIVATE cve_core)

    add_executable(cve_search_benchmark benchmarks/bench_search.cpp)
    target_link_libraries(cve_search_benchmark PRIVATE cve_core)
endif()
