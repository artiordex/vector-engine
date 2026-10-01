# cpp-vector-engine

고성능 모던 C++20 기반 벡터 유사도 검색 및 인덱싱 엔진 실습 프로젝트임.

---

## 1. 프로젝트 개요

대규모 임베딩 벡터에 대한 고속 코사인/내적/유클리디안 유사도 계산 및 최근접 이웃(K-NN) 탐색을 수행하는 C++20 엔진임.  
사내 RAG 파이프라인의 검색 엔진 하부 구조를 직접 구현하며 모던 C++ 언어 스펙, 캐시 친화적 메모리 정렬, CPU SIMD(AVX2/FMA) 인트린직, 향후 HNSW 인덱싱까지 단계별로 체득할 수 있도록 설계됨.

```mermaid
flowchart TD
    subgraph Storage ["1. Vector Storage"]
        VS["VectorStore<br>(32-Byte Aligned Contiguous Memory)"]
    end

    subgraph Compute ["2. Distance Computations"]
        DISP["Distance Dispatcher"]
        SCALAR["Scalar Baseline Loop"]
        AVX2["AVX2 + FMA SIMD Intrinsics<br>(8 floats / 256-bit register)"]
        DISP --> SCALAR
        DISP --> AVX2
    end

    subgraph Index ["3. Indexing Strategies"]
        FLAT["IndexFlat (Exact Search Baseline)"]
        HNSW["IndexHNSW (Graph-based ANN - 구현 예정)"]
    end

    subgraph App ["4. Interfaces & Tests"]
        CLI["cve_cli (데모 실행기)"]
        TEST["cve_tests (C++20 단위 테스트)"]
        BENCH["cve_benchmarks (스칼라 vs AVX2 속도 비교)"]
    end

    VS --> FLAT
    VS --> HNSW
    Compute --> FLAT
    Compute --> HNSW
    FLAT --> CLI
    FLAT --> TEST
    FLAT --> BENCH
```

---

## 2. 디렉터리 구조

```
cpp-vector-engine/
├── CMakeLists.txt           # C++20 표준 및 AVX2/FMA 빌드 정의
├── .gitignore               # Linux, Visual Studio, VS Code 공용 무시 설정
├── README.md                # 프로젝트 안내 문서
├── include/
│   └── cve/
│       ├── common.hpp       # 기본 타입, SearchResult, 32바이트 AlignedAllocator
│       ├── distance.hpp     # L2, Cosine, Dot 거리 계산 인터페이스
│       ├── vector_store.hpp # 캐시 친화적 연속 메모리 벡터 스토리지
│       └── index_flat.hpp   # 100% 재현율 Flat 인덱스 인터페이스
├── src/
│   ├── distance.cpp         # 스칼라 및 AVX2/FMA 인트린직 구현체
│   ├── vector_store.cpp     # 정렬 메모리 할당 및 벡터 버퍼 관리
│   ├── index_flat.cpp       # Max-heap 기반 Top-K 최근접 탐색 구현체
│   └── main.cpp             # 768차원 1만 건 벡터 검색 데모 CLI
├── tests/
│   └── test_main.cpp        # 무결성 검증 단위 테스트 스위트
└── benchmarks/
    └── bench_main.cpp       # 스칼라 대비 AVX2 가속 배율 측정기
```

---

## 3. 핵심 기술 요소

1. **모던 C++20**:
   - `std::span`을 통한 안전한 메모리 뷰 전달 및 복사 오버헤드 제거
   - `constexpr`, 강타입 `enum class`, 스마트 메모리 관리(RAII)
2. **하드웨어 친화적 메모리 정렬**:
   - AVX2 256비트 명령어 로딩 최적화를 위한 32바이트 정렬 할당자 (`cve::AlignedAllocator`)
   - Cache Line 친화적 1차원 연속 메모리 레이아웃
3. **SIMD 하드웨어 가속**:
   - Intel/AMD AVX2 (`__m256`) 및 FMA (`_mm256_fmadd_ps`) 인트린직 활용
   - 듀얼 누적기(Dual Accumulator) 및 루프 언롤링을 통한 CPU 파이프라인 포화
4. **Visual Studio & VS Code 크로스플랫폼**:
   - CMake 기반으로 Linux GCC/Clang 및 Windows MSVC 완벽 지원

---

## 4. 빌드 및 실행 방법

### (1) CMake 빌드 (Linux / WSL)

```bash
cd cpp-vector-engine
mkdir -p build && cd build

# CMake 구성 (C++20, Release 모드, AVX2 활성화)
cmake -DCMAKE_BUILD_TYPE=Release ..

# 전체 빌드
cmake --build . -j$(nproc)
```

### (2) 실행 방법

```bash
# 1. 메인 데모 실행 (1만 건 768차원 벡터 검색)
./cve_cli

# 2. 단위 테스트 실행
./cve_tests
# 또는
ctest --output-on-failure

# 3. 스칼라 vs AVX2 속도 비교 벤치마크 실행
./cve_benchmarks
```

### (3) Visual Studio (Windows)에서 열기
1. Visual Studio 실행 후 `폴더 열기(Open Folder)` 선택
2. `cpp-vector-engine` 폴더 지정
3. 대상 시스템을 `Local Machine`, 프리셋을 `x64 Debug (MSVC)`로 선택
4. 시작 항목에서 `cve_cli`를 선택하고 F5 또는 Ctrl+F5로 실행

## 5. Visual Studio를 VS Code처럼 맞추기

프로젝트 루트에서 다음 명령으로 Visual Studio에서 폴더를 엽니다.

```bash
vs .
```

Visual Studio의 사용자 설정에서 아래 항목을 한 번 적용하면 VS Code와 비슷한 편집 흐름으로 사용할 수 있습니다.

1. **다크 테마**: `Tools > Theme > Dark`
2. **VS Code 키맵**: `Tools > Options > Environment > Keyboard`에서 키보드 매핑을 `Visual Studio Code`로 선택
3. **에디터 글꼴**: `Tools > Options > Environment > Fonts and Colors`에서 `Text Editor` 글꼴을 `Fira Code`, 크기를 `14`로 지정
4. **화면 배치**: `Solution Explorer`를 왼쪽에, `Error List`와 `Output`을 아래에 배치하고 불필요한 창은 자동 숨김으로 전환

프로젝트의 `.editorconfig`와 `.clang-format`은 C++ 들여쓰기와 포맷 규칙을 공유합니다. CMake 설정에서는 `Tools > Options > CMake > General`에서 `CMakePresets.json`을 사용하도록 켜고 폴더를 다시 열어 주세요. 기본 디버그 프리셋은 `x64 Debug (MSVC)`입니다. Visual Studio Installer에서 `.vsconfig`를 가져오면 C++ 및 CMake 구성 요소를 맞출 수 있습니다.

---

## 6. 단계별 학습 로드맵

- [x] **Step 1 (골격 구축)**: 기본 CMake 구성, AlignedAllocator, VectorStore, 스칼라/AVX2 거리 계산기, IndexFlat, 데모 CLI.
- [ ] **Step 2 (멀티스레딩 가속)**: `std::jthread` 및 락프리 작업 큐 기반 배치 쿼리 병렬 처리.
- [ ] **Step 3 (HNSW 인덱스 구현)**: 다층 계층형 내비게이션 그래프(Hierarchical Navigable Small World) 인덱스 구현 (ANN).
- [ ] **Step 4 (파이썬 바인딩)**: `pybind11`을 활용하여 사내 RAG(`rag-vllm`) 파이프라인에서 직접 호출 가능한 C++ 모듈 패키징.
- [ ] **Step 5 (GPU 가속)**: CUDA 커널을 추가하여 대규모 배치 검색 시 CPU vs GPU 속도 비교.
