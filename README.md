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
        DISP["Runtime Distance Dispatcher"]
        SCALAR["Portable Scalar Baseline"]
        AVX2["AVX2 + FMA SIMD Intrinsics<br>(CPU/OS checked at runtime)"]
        DISP --> SCALAR
        DISP --> AVX2
    end

    subgraph Index ["3. Indexing Strategies"]
        FLAT["IndexFlat (Exact Search Baseline)"]
        HNSW["IndexHNSW (Graph-based ANN - 구현 예정)"]
    end

    subgraph App ["4. Interfaces & Tests"]
        CLI["cve_cli (데모 실행기)"]
        TEST["cve_tests (C++ 단위 테스트)"]
        CTEST["cve_c_api_tests (C ABI 호출 테스트)"]
        BENCH["cve_benchmarks (거리 커널 미시 벤치마크)"]
        SEARCH_BENCH["cve_search_benchmark (정확도/처리량 측정)"]
    end

    VS --> FLAT
    VS --> HNSW
    Compute --> FLAT
    Compute --> HNSW
    FLAT --> CLI
    FLAT --> TEST
    FLAT --> CTEST
    FLAT --> BENCH
    FLAT --> SEARCH_BENCH
```

---

## 2. 디렉터리 구조

```
cpp-vector-engine/
├── CMakeLists.txt           # C/C++ 빌드, 런타임 디스패치 옵션
├── README.md
├── include/cve/
│   ├── c_api.h              # 버전/상태 코드가 있는 C ABI
│   ├── common.hpp           # 타입, 검색 결과, 정렬 할당자
│   ├── distance.hpp         # 스칼라/SIMD 거리 API
│   ├── vector_store.hpp     # 연속 메모리 저장소
│   └── index_flat.hpp       # 정확 검색 인덱스
├── src/
│   ├── distance.cpp         # 스칼라 계산과 런타임 CPU 판별
│   ├── distance_avx2.cpp    # AVX2/FMA 전용 커널
│   ├── vector_store.cpp     # 검증된 단건/배치 저장
│   ├── index_flat.cpp       # Top-K 정확 검색
│   ├── c_api.cpp            # C ABI와 스레드 안전 핸들
│   └── main.cpp             # 검색 데모 CLI
├── tests/
│   ├── test_main.cpp        # C++ 코어 회귀 테스트
│   └── test_c_api.c         # C ABI 호출 테스트
└── benchmarks/
    └── bench_main.cpp      # 거리 커널 미시 벤치마크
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
   - AVX2/FMA 커널만 별도 ISA 옵션으로 컴파일하고 실행 시 CPU와 OS 상태를 확인
   - 미지원 CPU와 ARM에서는 스칼라 커널로 자동 대체
   - 듀얼 누적기와 루프 언롤링 사용
4. **원본/정제 데이터 추적**:
   - 문서·청크 ID, 원본/정제 종류, content hash, embedding model, revision을 벡터에 연결
   - 검색 결과를 문서·종류·모델 조건으로 필터링
5. **C ABI 연동 및 병렬 검색**:
   - ABI 버전, 상태 코드, 용량 검사, 배치 추가·검색 제공
   - 배치 쿼리 worker 수를 지정하고 읽기 호출을 병렬 처리
6. **Visual Studio & VS Code 크로스플랫폼**:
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
./cve_c_api_tests
# 또는
ctest --output-on-failure

# 3. 거리 커널 미시 벤치마크 실행
./cve_benchmarks

# 4. 정확 검색 결과와 순차/병렬 처리량 측정
./cve_search_benchmark
# 인자 순서: 벡터 수 차원 쿼리 수 Top-K worker 수(생략 시 자동)
./cve_search_benchmark 10000 256 128 10 4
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

## 6. C ABI 및 rag-vllm 연동

`cve_shared`는 `include/cve/c_api.h`의 C ABI를 제공한다. `cve_abi_version()`은 ABI 버전 `1`을 반환한다. 상태 코드와 출력 용량 검사를 포함한 API를 사용하면 실패 원인과 작은 버퍼를 구분할 수 있다. 기존 단건 호환 함수도 유지한다.

벡터 메타데이터는 `document_id`, `chunk_id`, 원본/정제 종류, content hash, embedding model, revision을 보관한다. 검색은 문서·종류·임베딩 모델로 필터링할 수 있다. 동일한 문서/청크/종류/모델 조합을 upsert 키로 사용하며, 문서 삭제와 벡터 ID 삭제는 tombstone으로 처리해 남은 ID를 바꾸지 않는다.

`cve_index_search_batch()`는 worker 수를 `cve_index_set_worker_count()`로 지정할 수 있고, 0은 하드웨어 동시성에 맡긴다. 결과는 row-major이며 `out_counts`가 각 쿼리의 결과 수를 나타낸다. C ABI 핸들은 읽기 검색을 동시에 처리하고, 변경 작업은 잠금으로 보호한다. 핸들 파괴는 진행 중인 호출이 끝난 뒤 해야 한다. `cve_last_error()`는 같은 스레드에서 다음 C ABI 호출 전까지 유효하다.

`cve_index_save()`는 벡터, 삭제 상태, 메타데이터, metric과 dimension을 버전이 있는 snapshot으로 저장하고 체크섬을 검증한다. 임시 파일에 기록한 뒤 교체한다. `cve_index_load()`는 손상·지원하지 않는 버전·잘못된 차원을 거부한다. 삭제된 ID 슬롯도 보존하므로 복구 뒤 ID가 재사용되지 않는다.

거리 의미는 L2 제곱 거리, 코사인 거리 `1 - cosine_similarity`, 음수 내적이다. 영벡터가 포함된 코사인 거리는 `1.0`이다. 벡터 추가와 검색은 NaN 및 무한대 입력을 거부한다. `cve_search_benchmark`는 Flat의 독립 전체 정렬 참조와 Top-K 일치율, 단건 p50/p95 지연, 순차/병렬 배치 처리량을 측정한다.

현재 인덱스는 정확한 Flat 검색이다. HNSW/ANN, GPU 검색, snapshot 자동 회전, 실제 `rag-vllm` end-to-end 처리량 측정은 아직 범위 밖이며, 서비스 배포 전 진단 워크로드로 별도 평가해야 한다.

```bash
cmake -S . -B build -DBUILD_TESTS=OFF -DBUILD_BENCHMARKS=OFF -DENABLE_AVX2=ON
cmake --build build --target cve_shared -j2
```

기본 개발 배치는 형제 경로의 `build/libcve_shared.so`를 탐색한다. 다른 위치에서는 `CPP_VECTOR_ENGINE_LIBRARY`에 라이브러리 절대 경로를 설정한다. `cve_benchmarks`는 거리 커널의 미시 벤치마크이며 전체 검색이나 운영 환경 처리량을 나타내지 않는다.

---

## 7. 단계별 학습 로드맵

- [x] **Step 1 (골격 구축)**: 기본 CMake 구성, AlignedAllocator, VectorStore, 스칼라/AVX2 거리 계산기, IndexFlat, 데모 CLI.
- [x] **Step 2 (데이터 추적)**: 원본/정제 메타데이터, 문서 필터, content hash와 embedding model provenance.
- [x] **Step 3 (갱신·삭제)**: upsert, 문서/ID 삭제, tombstone으로 안정 ID 유지.
- [x] **Step 4 (snapshot)**: 버전·체크섬이 있는 저장/복구와 손상 검증.
- [x] **Step 5 (병렬 검색과 평가)**: worker 수 설정, batch parallel search, exact Top-K 참조 벤치마크.
- [ ] **Step 6 (HNSW 인덱스)**: 다층 계층형 내비게이션 그래프 기반 ANN 및 Flat 대비 recall 평가.
- [ ] **Step 7 (런타임 연동 검증)**: 실제 Python 어댑터의 버전 관리와 `rag-vllm` end-to-end 처리량 검증.
- [ ] **Step 8 (GPU 가속)**: CUDA 검색 및 CPU/GPU 측정.
