// 파일명: build.rs
// 경로: rust/build.rs
// 목적: CMake로 기존 엔진을 빌드하고 대상 플랫폼의 C++ 런타임을 연결함
// 작성자: AI전략팀
// 작성일: 2026-12-15
// 수정일: 2026-12-17
fn main() {
    for file in [
        "../include",
        "../src",
        "../CMakeLists.txt",
        "CMakeLists.txt",
    ] {
        println!("cargo:rerun-if-changed={file}");
    }
    let path = cmake::Config::new(".").build_target("cve_core").build();
    println!(
        "cargo:rustc-link-search=native={}/build/engine",
        path.display()
    );
    // Visual Studio 등은 빌드 종류에 따라 라이브러리를 별도 하위 폴더에 저장함
    for config in ["Debug", "Release", "RelWithDebInfo", "MinSizeRel"] {
        println!(
            "cargo:rustc-link-search=native={}/build/engine/{config}",
            path.display()
        );
    }
    println!("cargo:rustc-link-lib=static=cve_core");
    let target = std::env::var("TARGET").unwrap();
    if !target.contains("msvc") {
        println!(
            "cargo:rustc-link-lib={}",
            if target.contains("apple") {
                "c++"
            } else {
                "stdc++"
            }
        );
    }
}
