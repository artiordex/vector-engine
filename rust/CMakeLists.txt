# 파일명: CMakeLists.txt
# 경로: rust/CMakeLists.txt
# 목적: Cargo 전용 정적 라이브러리에 C 인터페이스를 포함함
# 작성자: AI전략팀
# 작성일: 2026-12-15
# 수정일: 2026-12-17
cmake_minimum_required(VERSION 3.20)
project(cve_rust LANGUAGES C CXX)
set(BUILD_TESTS OFF CACHE BOOL "")
set(BUILD_BENCHMARKS OFF CACHE BOOL "")
add_subdirectory(.. engine EXCLUDE_FROM_ALL)
# Rust 실행 파일이 별도 공유 라이브러리 없이 C 함수를 호출할 수 있도록 같은 정적 라이브러리에 넣음
target_sources(cve_core PRIVATE ../src/c_api.cpp)
set_target_properties(cve_core PROPERTIES POSITION_INDEPENDENT_CODE ON)
