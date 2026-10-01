cmake_minimum_required(VERSION 3.20)
project(cpp-vector-engine
    VERSION 0.1.0
    DESCRIPTION "High-performance C++20 Vector Search & Similarity Engine"
    LANGUAGES CXX
)

# C++20 표준 강제
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# 빌드 옵션
option(ENABLE_AVX2 "AVX2 및 FMA SIMD 가속 활성화" ON)
option(BUILD_TESTS "단위 테스트 빌드" ON)
option(BUILD_BENCHMARKS "성능 벤치마크 빌드" ON)

# 컴파일러별 최적화 및 경고 플래그
if(MSVC)
    add_compile_options(/W4 /permissive-)
    if(ENABLE_AVX2)
        add_compile_options(/arch:AVX2)
        add_compile_definitions(CVE_ENABLE_AVX2=1)
    endif()
else()
    add_compile_options(-Wall -Wextra -Wpedantic -O3)
    if(ENABLE_AVX2)
        add_compile_options(-mavx2 -mfma)
        add_compile_definitions(CVE_ENABLE_AVX2=1)
    endif()
endif()

# 소스 및 헤더 파일 목록
set(CVE_HEADERS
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

# Visual Studio 탐색기 폴더 트리 구조 매핑
source_group(TREE ${CMAKE_CURRENT_SOURCE_DIR} FILES ${CVE_HEADERS} ${CVE_SOURCES})

# 핵심 라이브러리 (cve_core)
add_library(cve_core STATIC
    ${CVE_HEADERS}
    ${CVE_SOURCES}
)

target_include_directories(cve_core PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

# 메인 CLI 실행 바이너리
add_executable(cve_cli src/main.cpp)
target_link_libraries(cve_cli PRIVATE cve_core)

# 단위 테스트
if(BUILD_TESTS)
    enable_testing()
    add_executable(cve_tests tests/test_main.cpp)
    target_link_libraries(cve_tests PRIVATE cve_core)
    add_test(NAME cve_unit_tests COMMAND cve_tests)
endif()

# 벤치마크 실행 바이너리
if(BUILD_BENCHMARKS)
    add_executable(cve_benchmarks benchmarks/bench_main.cpp)
    target_link_libraries(cve_benchmarks PRIVATE cve_core)
endif()
