<!--
=============================================================================
파일명: README.md
경로: README.md
목적: 숫자 세 쌍으로 벡터 검색 원리를 설명하고 C++과 Rust에서 실행하는 방법을 안내함
작성자: AI전략팀
작성일: 2026-10-01
수정일: 2026-12-20
=============================================================================
-->

# <img src="assets/brand/vector-engine.svg" alt="" width="36" height="36"> vector-engine

**숫자 배열을 저장하고, 기준 배열과 가까운 순서로 ID와 점수를 돌려주는 검색 엔진임**

문서 검색에서는 외부 모델이 문장이나 문서 조각을 숫자 배열로 바꾸는 작업을 먼저 수행함
이 과정을 **임베딩**이라고 하며, 엔진은 이미 만들어진 배열을 받아 비교함
아래 예제는 직접 정한 숫자만 사용하므로 모델을 설치할 필요가 없음

## Agent

- Owner = vector-engine · C++·Rust 벡터 검색
- I/O = 후보 벡터·질의·범위 → 순위·점수·근거
- Start = `cmake -S . -B build/demo && cmake --build build/demo`
- Verify = `ctest --test-dir build/demo --output-on-failure`
- Why only = 선택 · WSL `kproject docs vector-engine` · 미설치 시 계약+코드

## Human

[규칙](AGENTS.md) · [목표](GOAL.md) · [스킬](SKILLS.md)

## 숫자 두 개로 검색해 보기

`[1, 0]`처럼 숫자를 순서대로 묶은 것이 **벡터**임
숫자가 두 개이므로 **2차원**이고, 찾고 싶은 기준 벡터를 **질의**라고 함

질의 `[1, 0]`을 오른쪽 화살표로 생각하고 세 벡터의 방향을 비교함

| 저장된 ID | 벡터 | 질의와의 관계 | 코사인 거리 |
|---:|---|---|---:|
| 0 | `[1, 0]` | 오른쪽으로 같은 방향임 | 0 |
| 1 | `[0, 1]` | 위쪽으로 직각을 이룸 | 1 |
| 2 | `[-1, 0]` | 왼쪽으로 정반대 방향임 | 2 |

`top_k`는 결과를 최대 몇 개까지 받을지 정하는 값임
`top_k = 2`라면 거리가 작은 **ID 0과 ID 1**을 차례로 반환함
질의를 `[-1, 0]`으로 바꾸면 **ID 2와 ID 1**이 나오는지 직접 확인할 수 있음

```cpp
#include "cve/index_flat.hpp"
#include <iostream>

int main() {
    cve::IndexFlat index(2, cve::MetricType::Cosine);
    const float rows[] = {1, 0,  0, 1,  -1, 0};
    index.add_batch(rows, 3);  // 숫자 두 개씩 묶은 벡터 세 개를 넣음
    const float query[] = {1, 0};
    for (const auto& hit : index.search(query, 2)) {
        std::cout << hit.id << ' ' << hit.score << '\n';
    }
}
```

[Rust에서도 같은 예제 실행하기](rust/README.md) · [검색 함수의 입력과 반환값](include/cve/index_flat.hpp)

## Linux와 WSL에서 실행하기

CMake 3.20 이상과 C11, C++20을 지원하는 컴파일러가 필요함
저장소 최상위 폴더에서 아래 명령을 실행함

```bash
cmake -S . -B build/demo -DCMAKE_BUILD_TYPE=Release
cmake --build build/demo -j 2
ctest --test-dir build/demo --output-on-failure
```

위 C++ 예제를 `build/demo/search.cpp`로 저장한 뒤 다음 명령으로 실행함
각 줄은 ID와 거리이며 `0 0` 다음에 `1 1`이 출력되면 정상임

```bash
c++ -std=c++20 -Iinclude build/demo/search.cpp build/demo/libcve_core.a -pthread -o build/demo/search
./build/demo/search
```

바로 실행할 수 있는 [기본 데모](src/main.cpp)도 포함함
`./build/demo/cve_cli`는 768차원 벡터 1만 개를 생성해 가장 가까운 5개를 출력함
768은 이 데모에서 정한 값이며 실제 차원은 사용하는 모델에 따라 달라짐

## 점수 읽는 법

모든 방식에서 **점수가 작을수록 앞에 오며**, 동점이면 작은 ID를 먼저 반환함

| C++ 기준 | 계산 방법 | `[1, 0]`과 `[0, 1]`의 점수 |
|---|---|---:|
| `L2` 기본값 | 좌표별 차이를 제곱해 더함 제곱근은 생략함 | `(1-0)² + (0-1)² = 2` |
| `Cosine` | 1에서 두 벡터의 방향이 얼마나 같은지 나타내는 코사인 유사도를 뺌 | `1 - 0 = 1` |
| `InnerProduct` | 같은 위치의 숫자를 곱해 더한 뒤 부호를 바꿈 | `-(1×0 + 0×1) = 0` |

- `[1, 0]`과 `[2, 0]`은 방향이 같아 코사인 거리는 0이고 제곱 거리는 1임
- 모든 숫자가 0인 벡터는 방향이 없으므로 엔진에서 코사인 거리를 1로 정함
- 코사인 거리는 원본 좌표를 `double`로 승격해 계산한 뒤 `float`로 반환함 AVX2에서는 상위 후보에 들 수 없는 행만 먼저 걸러냄
- 유사도가 0에 가까운 두 벡터의 부호를 구별하려면 C의 `cve_cosine_similarity` 또는 Rust의 `cosine_similarity`로 직접 비교함 거리 1 근처에서 반올림한 뒤 1에서 빼면 작은 점수가 사라질 수 있음
- 색인에 넣는 벡터와 질의는 차원이 같아야 하며 `NaN`과 무한대는 거부함

## 코드 따라 읽기

| 순서 | 파일과 함수 | 확인할 내용 |
|---|---|---|
| 1 | [vector_store.cpp](src/vector_store.cpp) · `add_batch` | 배열에 벡터를 나란히 저장함 ID에 차원을 곱하면 해당 행의 시작 위치가 됨 |
| 2 | [index_flat.cpp](src/index_flat.cpp) · `search` | 삭제한 행과 필터에 맞지 않는 행을 건너뛰고 나머지를 전부 비교함 |
| 3 | [distance.cpp](src/distance.cpp) · `compute_distance` | 거리 기준에 맞춰 점수를 계산함 지원하는 환경에서는 [AVX2와 FMA](src/distance_avx2.cpp)로 여러 숫자를 함께 계산함 |
| 4 | [common.hpp](include/cve/common.hpp) · `SearchResult` | 점수와 ID로 순위를 정함 `search`는 가장 가까운 k개만 보관하고 순서대로 반환함 |
| 5 | [index_flat.cpp](src/index_flat.cpp) · `search_batch` | 여러 질의를 스레드에 나눠 맡기고 결과를 원래 질의 순서에 맞춰 반환함 |

`IndexFlat`은 조건에 맞는 모든 벡터를 비교하는 방식임
후보가 k개 차면 현재 후보 중 순위가 가장 낮은 항목과 새 항목만 비교하면 됨
이를 위해 **최대 힙**이라는 자료구조를 사용하며, 힙의 맨 위에는 교체할 후보가 있음

### 문서 수정과 삭제

- 문서 정보인 `VectorMetadata`에 문서 ID, 조각 ID, 원본·정제본 구분, 모델 이름, 내용 해시, 버전 번호를 담음
- `add`는 문서와 조각 ID를 함께 지정하거나 함께 비워 둠 두 ID를 지정한 경우 같은 문서·조각·종류·모델 조합을 중복으로 넣을 수 없음
- `upsert`는 두 ID가 필수임 같은 조합이 있으면 ID를 유지하고 내용을 교체함 최신 버전인지는 호출자가 확인함
- 행 수를 알면 `IndexFlat::reserve(예상_전체_행_수)`로 벡터와 메타데이터 공간을 미리 확보함 모를 때는 공간이 부족해질 때마다 묶음으로 늘림 예약해도 문서 수와 ID는 바뀌지 않음
- `remove(1)`은 ID 1을 검색에서 제외함 위 세 행에서 실행하면 `size()`는 2이고 삭제한 자리까지 세는 `slots()`는 3임 다음 ID는 3임
- `save`는 삭제한 벡터와 문서 정보까지 파일에 보존함 `load`는 파일 버전과 손상 여부를 검사하고 삭제 상태와 ID를 그대로 복원함

## 다른 앱에서 사용하기

| 사용처 | 연결 방법 |
|---|---|
| C++ | CMake의 `cve_core`를 연결하고 `cve::IndexFlat`을 사용함 |
| Rust | [Rust 사용 안내](rust/README.md)에 따라 `Index`를 사용함 빌드할 때 C++ 엔진도 함께 포함함 |
| C와 Python | `cve_shared`를 불러 [C 함수](include/cve/c_api.h)를 호출함 `cve_abi_version()`으로 호출 규격 버전 1을 확인함 |
| [`kproject` 준비·확인](rust/README.md#공통-순위-도구) | `feature-rank`는 특성 번호로, `embedding-rank`는 이미 계산한 벡터로 후보의 순위를 정함 |

`local-vllm`은 기본적으로 형제 폴더인 `vector-engine/build`에서 공유 라이브러리를 찾음
위 예제처럼 다른 위치에 빌드했다면 Linux에서 다음과 같이 절대 경로를 지정한 셸에서 앱을 시작함

```bash
export CPP_VECTOR_ENGINE_LIBRARY="$PWD/build/demo/libcve_shared.so"
```

공유 라이브러리만 필요하면 `cmake --build build/demo --target cve_shared -j 2`를 사용함
C에서 호출할 때는 상태 코드를 먼저 확인함 오류 설명은 같은 스레드의 다음 호출 전에 `cve_last_error()`로 읽어야 함
같은 핸들로 여러 검색을 실행할 수 있고 모든 호출이 끝난 뒤 `cve_index_destroy`로 해제함

<details>
<summary>성능 측정과 향후 개발 범위</summary>

```bash
./build/demo/cve_benchmarks
./build/demo/cve_search_benchmark 10000 256 128 10 4
./build/demo/cve_search_benchmark 4096 384 32 10 2 5 cosine
```

첫 명령은 거리 계산 시간만 비교함
검색 측정 인자는 순서대로 벡터 수, 차원, 질의 수, 최대 결과 수, 스레드 수, 반복 수, 거리 기준임
반복 수 기본값은 1이며 거리 기준은 `l2`가 기본값임 마지막 예제는 코사인 거리로 5회 반복함
전수 비교로 구한 상위 결과와 순차·일괄 검색의 ID 순서와 점수를 대조하며 초당 질의 수와 지연 시간을 측정함
`p95`는 질의의 약 95%가 해당 시간 이내에 끝났다는 의미임

CPU와 운영체제가 가속 기능을 지원하지 않으면 한 좌표씩 계산함
기본 계산만 빌드하려면 CMake 구성 명령에 `-DENABLE_AVX2=OFF`를 추가함
기본값은 CPU에서 모든 행과 비교하는 방식임 [Rust 실행 옵션](rust/README.md#점수와-근사-검색)에서 HNSW로 비교할 후보를 줄이거나 후보 그래프에 INT8을 사용할 수 있음 소량의 자료는 그래프를 만드는 비용이 더 클 수 있음
C 호출에서 허용된 ID 목록이 있으면 `cve_index_search_subset`에 오름차순으로 중복 없이 전달함 빈 목록에는 결과가 없으며 범위를 벗어나거나 중복된 ID는 오류로 처리함 local-vllm의 C++ 저장소는 프로젝트·부서·등급·품질·문서 조건을 먼저 적용함 예전 라이브러리는 전수 검색 후 같은 목록과 대조함

GPU 선택은 Toolkit의 `kproject similar`에서 PyTorch로 처리함 C++ 라이브러리 자체는 CPU에서 실행함 실제 `local-vllm`의 운영 자료로 검색 품질과 전체 처리량을 평가하는 작업은 남아 있음

</details>

<details>
<summary>Windows에서 Visual Studio로 실행하기</summary>

1. Visual Studio Installer에서 [.vsconfig](.vsconfig)를 가져와 C++과 CMake 구성 요소를 준비함
2. `폴더 열기`로 저장소를 열고 `Local Machine`과 [x64 Debug (MSVC)](CMakePresets.json)를 선택함
3. 시작 항목을 `cve_cli`로 지정한 뒤 F5 또는 Ctrl+F5로 실행함

프리셋이 보이지 않으면 `Tools > Options > CMake > General`에서 `CMakePresets.json` 사용을 켜고 폴더를 다시 열어 확인함
`vs` 명령을 등록한 환경에서는 `vs .`로도 열 수 있음

VS Code와 비슷한 편집 환경을 원하면 `Tools > Theme > Dark`와 `Tools > Options > Environment > Keyboard`의 `Visual Studio Code` 키 설정을 선택함
`Fonts and Colors`에서 `Text Editor` 글꼴을 `Fira Code` 14로 설정하고 왼쪽에 `Solution Explorer`, 아래에 `Error List`와 `Output`을 배치함
공통 편집 규칙은 [.editorconfig](.editorconfig)와 [.clang-format](.clang-format)을 사용함

</details>
