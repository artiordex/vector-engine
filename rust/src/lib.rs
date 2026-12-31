// 파일명: lib.rs
// 경로: rust/src/lib.rs
// 목적: C++ 색인의 소유권과 버퍼 경계를 Rust에서 관리함
// 작성자: AI전략팀
// 작성일: 2026-12-15
// 수정일: 2026-12-20

//! 숫자 배열을 넣은 뒤 가까운 순서대로 ID와 점수를 찾는 C++ 검색 엔진의 Rust 인터페이스임
//!
//! 두 숫자씩 묶은 세 행에서 `[1, 0]`과 방향이 가장 비슷한 두 행을 찾는 예제임
//!
//! ```
//! use vector_engine::{Index, Metric};
//! let mut index = Index::new(2, Metric::Cosine)?;
//! index.add_batch(&[1., 0., 0., 1., -1., 0.], 2)?;
//! let hits = index.search(&[1., 0.], 2)?;
//! assert_eq!(hits, vec![(0, 0.), (1, 1.)]);
//! # Ok::<(), vector_engine::Error>(())
//! ```

#[cfg(feature = "ann")]
pub mod ann;
pub mod batch;
pub mod topics;

use std::{
    ffi::{c_char, c_int, c_void, CStr, CString},
    ptr::NonNull,
};
type Handle = *mut c_void;
extern "C" {
    fn cve_abi_version() -> u32;
    fn cve_last_error() -> *const c_char;
    fn cve_cosine_similarity(a: *const f32, b: *const f32, dim: usize, out: *mut f32) -> c_int;
    fn cve_index_create_ex(dim: usize, metric: c_int, out: *mut Handle) -> c_int;
    fn cve_index_destroy(h: Handle);
    fn cve_index_load(path: *const c_char, out: *mut Handle) -> c_int;
    fn cve_index_save(h: Handle, path: *const c_char) -> c_int;
    fn cve_index_add_ex(h: Handle, data: *const f32, dim: usize, id: *mut u32) -> c_int;
    fn cve_index_add_batch(
        h: Handle,
        data: *const f32,
        n: usize,
        dim: usize,
        id: *mut u32,
    ) -> c_int;
    fn cve_index_remove(h: Handle, id: u32) -> c_int;
    fn cve_index_size_ex(h: Handle, n: *mut usize) -> c_int;
    fn cve_index_search_ex(
        h: Handle,
        q: *const f32,
        dim: usize,
        k: usize,
        ids: *mut u32,
        scores: *mut f32,
        capacity: usize,
        n: *mut usize,
    ) -> c_int;
}
/// 가까운 순서를 정하는 기준임 세 방식 모두 작은 점수를 먼저 반환함
#[derive(Debug, Clone, Copy)]
#[repr(i32)]
pub enum Metric {
    /// 같은 위치에 있는 숫자끼리 뺀 뒤 차이의 제곱을 더함
    SquaredL2 = 0,
    /// 방향이 같으면 0, 반대면 2임 한쪽이라도 길이가 0이면 1을 반환함
    Cosine = 1,
    /// 같은 위치의 숫자끼리 곱해 더한 값이 클수록 앞에 오도록 부호를 바꿈
    NegativeDot = 2,
}
/// 오류 코드와 호출 직후 복사한 설명임
#[derive(Debug)]
pub struct Error {
    pub code: i32,
    pub message: String,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.code)
    }
}
impl std::error::Error for Error {}
type Result<T> = std::result::Result<T, Error>;
fn invalid(s: &str) -> Error {
    Error {
        code: 1,
        message: s.into(),
    }
}
fn check(code: i32) -> Result<()> {
    if code == 0 {
        return Ok(());
    }
    // 다음 엔진 호출 전에 스레드 전용 문자열을 복사함
    let message = unsafe { CStr::from_ptr(cve_last_error()) }
        .to_string_lossy()
        .into_owned();
    Err(Error { code, message })
}
fn path(s: &str) -> Result<CString> {
    CString::new(s).map_err(|_| invalid("경로에 NUL을 사용할 수 없음"))
}
/// 같은 차원의 유한한 두 벡터에서 코사인 유사도 -1~1을 바로 구함
/// 빈 배열은 거부함 영벡터의 유사도는 0임 거리로 바꿨다가 복원할 때 사라지는 작은 점수도 보존함
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> Result<f32> {
    if a.is_empty() || a.len() != b.len() {
        return Err(invalid("두 벡터의 차원은 같고 1 이상이어야 함"));
    }
    let mut score = 0.;
    check(unsafe { cve_cosine_similarity(a.as_ptr(), b.as_ptr(), a.len(), &mut score) })?;
    Ok(score)
}
/// C++ 색인 하나를 독점 소유하며 종료 시 자동 해제함
pub struct Index(NonNull<c_void>);
impl Drop for Index {
    fn drop(&mut self) {
        unsafe { cve_index_destroy(self.0.as_ptr()) }
    }
}
impl Index {
    fn open(create: impl FnOnce(*mut Handle) -> i32) -> Result<Self> {
        if unsafe { cve_abi_version() } != 1 {
            return Err(invalid("지원하지 않는 ABI"));
        }
        let mut h = std::ptr::null_mut();
        check(create(&mut h))?;
        NonNull::new(h).map(Self).ok_or_else(|| invalid("빈 핸들"))
    }
    /// 벡터 한 개에 담을 숫자 개수 `dim`과 거리 기준으로 빈 색인을 만듦 `dim`은 1 이상이어야 함
    pub fn new(dim: usize, metric: Metric) -> Result<Self> {
        Self::open(|h| unsafe { cve_index_create_ex(dim, metric as i32, h) })
    }
    /// 기존 C++ 엔진이 저장한 색인을 복원함
    pub fn load(file: &str) -> Result<Self> {
        let p = path(file)?;
        Self::open(|h| unsafe { cve_index_load(p.as_ptr(), h) })
    }
    /// 삭제한 행까지 포함한 C++ 색인을 저장함 같은 경로에 파일이 있으면 교체함
    pub fn save(&self, file: &str) -> Result<()> {
        let p = path(file)?;
        check(unsafe { cve_index_save(self.0.as_ptr(), p.as_ptr()) })
    }
    /// 벡터 한 개를 복사하고 0부터 시작하는 ID를 반환함 차원이 다르거나 무한대 또는 NaN이 있으면 거부함
    pub fn add(&mut self, v: &[f32]) -> Result<u32> {
        let mut id = 0;
        check(unsafe { cve_index_add_ex(self.0.as_ptr(), v.as_ptr(), v.len(), &mut id) })?;
        Ok(id)
    }
    /// 배열을 `dim`개씩 나눠 넣고 첫 ID를 반환함 빈 배열이나 마지막 행이 덜 채워진 입력은 거부함
    pub fn add_batch(&mut self, v: &[f32], dim: usize) -> Result<u32> {
        if dim == 0 || v.is_empty() || v.len().checked_rem(dim) != Some(0) {
            return Err(invalid("불완전한 벡터 배열"));
        }
        let mut id = 0;
        check(unsafe {
            cve_index_add_batch(self.0.as_ptr(), v.as_ptr(), v.len() / dim, dim, &mut id)
        })?;
        Ok(id)
    }
    /// 해당 ID를 검색에서 제외함 없거나 이미 지운 ID는 오류를 반환함
    pub fn remove(&mut self, id: u32) -> Result<()> {
        check(unsafe { cve_index_remove(self.0.as_ptr(), id) })
    }
    /// 삭제되지 않은 벡터 수를 반환함
    pub fn size(&self) -> Result<usize> {
        let mut n = 0;
        check(unsafe { cve_index_size_ex(self.0.as_ptr(), &mut n) })?;
        Ok(n)
    }
    /// 색인과 차원이 같은 벡터 `q`를 받아 가까운 순서로 최대 `k`개의 `(ID, 점수)`를 반환함
    /// 동점이면 작은 ID가 앞서며 `k`가 0이면 빈 목록을 반환함
    pub fn search(&self, q: &[f32], k: usize) -> Result<Vec<(u32, f32)>> {
        let cap = k.min(self.size()?);
        let mut ids = vec![0; cap];
        let mut scores = vec![0.; cap];
        let mut n = 0;
        // 두 버퍼는 같은 길이이며 엔진은 용량 확인 후에만 기록함
        check(unsafe {
            cve_index_search_ex(
                self.0.as_ptr(),
                q.as_ptr(),
                q.len(),
                k,
                ids.as_mut_ptr(),
                scores.as_mut_ptr(),
                cap,
                &mut n,
            )
        })?;
        Ok(ids.into_iter().zip(scores).take(n).collect())
    }
}
#[test]
fn direct_similarity_keeps_small_scores_and_rejects_invalid_vectors() {
    assert!(cosine_similarity(&[], &[]).is_err());
    assert!(cosine_similarity(&[1.], &[1., 0.]).is_err());
    assert!(cosine_similarity(&[f32::INFINITY], &[0.]).is_err());
    assert!(cosine_similarity(&[0.], &[f32::NAN]).is_err());
    assert_eq!(cosine_similarity(&[1., 0.], &[0., 0.]).unwrap(), 0.);
    for x in [-1e-9, 1e-9] {
        assert_eq!(cosine_similarity(&[1., 0.], &[x, 1.]).unwrap(), x);
    }
}
#[test]
fn search_contract() {
    for (metric, best) in [
        (Metric::SquaredL2, 0.),
        (Metric::Cosine, 0.),
        (Metric::NegativeDot, -1.),
    ] {
        let mut idx = Index::new(2, metric).unwrap();
        assert!(idx.search(&[1., 0.], 2).unwrap().is_empty());
        assert!(idx.add_batch(&[1.], 2).is_err());
        assert_eq!(idx.add(&[1.]).unwrap_err().code, 2);
        idx.add_batch(&[1., 0., 0., 1.], 2).unwrap();
        assert_eq!(idx.search(&[1., 0.], 4).unwrap()[0], (0, best));
        idx.remove(0).unwrap();
        assert_eq!(idx.search(&[1., 0.], 1).unwrap()[0].0, 1);
    }
}
