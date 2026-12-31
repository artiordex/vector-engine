// =============================================================================
// 파일명: batch.rs
// 경로: rust/src/batch.rs
// 목적: 대기열과 수집 시간을 제한하고 기존 C++ 일괄 검색을 호출함
// 작성자: AI전략팀
// 작성일: 2026-12-20
// 수정일: 2026-12-20
// =============================================================================

//! 색인·범위·모델 판본별로 큐를 분리함 대기 상한은 요청 수집 시간에만 적용함
use super::{check, invalid, Index, Result};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::time::{Duration, Instant};

/// 포화와 종료 시 요청 소유권을 호출자에게 반환하는 송신기임
#[derive(Clone)]
pub struct Submit<T>(SyncSender<(Instant, T)>);

/// 최초 요청의 대기 기한 또는 최대 개수에 도달하면 한 묶음을 반환함
pub struct Batches<T> {
    receiver: Receiver<(Instant, T)>,
    max_size: usize,
    max_wait: Duration,
}

/// 최대 64개씩 수집하며 큐 용량은 1~4096개임 빈 큐는 최초 요청까지 대기함
pub fn bounded<T>(
    capacity: usize,
    max_size: usize,
    max_wait: Duration,
) -> Result<(Submit<T>, Batches<T>)> {
    if !(1..=4096).contains(&capacity)
        || !(1..=64).contains(&max_size)
        || max_wait > Duration::from_secs(1)
    {
        return Err(invalid("배치 크기 또는 대기 상한 오류"));
    }
    let (tx, receiver) = sync_channel(capacity);
    Ok((
        Submit(tx),
        Batches {
            receiver,
            max_size,
            max_wait,
        },
    ))
}

impl<T> Submit<T> {
    /// 큐가 꽉 차면 차단하지 않고 즉시 Full로 응답함
    pub fn submit(&self, item: T) -> std::result::Result<(), TrySendError<T>> {
        self.0
            .try_send((Instant::now(), item))
            .map_err(|e| match e {
                TrySendError::Full((_, item)) => TrySendError::Full(item),
                TrySendError::Disconnected((_, item)) => TrySendError::Disconnected(item),
            })
    }
}

impl<T> Iterator for Batches<T> {
    type Item = Vec<T>;
    fn next(&mut self) -> Option<Self::Item> {
        let (start, first) = self.receiver.recv().ok()?;
        let mut out = Vec::with_capacity(self.max_size);
        out.push(first);
        while out.len() < self.max_size {
            // 이미 도착한 요청은 추가 대기 없이 병합하고 새 요청으로 기한을 늘리지 않음
            let left = self.max_wait.saturating_sub(start.elapsed());
            let next = if left.is_zero() {
                self.receiver.try_recv().ok()
            } else {
                self.receiver.recv_timeout(left).ok()
            };
            let Some((_, item)) = next else { break };
            out.push(item);
        }
        Some(out)
    }
}

extern "C" {
    fn cve_index_search_batch(
        h: *mut std::ffi::c_void,
        queries: *const f32,
        rows: usize,
        dim: usize,
        k: usize,
        ids: *mut u32,
        distances: *mut f32,
        capacity: usize,
        counts: *mut usize,
    ) -> i32;
}

/// 요청 한 건의 (문서 번호, 거리) 목록임
pub type Hits = Vec<(u32, f32)>;

impl Index {
    /// 연속 배열에서 같은 차원의 질의 1~64개를 검색함 반환 결과는 입력 행 순서임
    pub fn search_batch(&self, data: &[f32], dim: usize, k: usize) -> Result<Vec<Hits>> {
        if data.len().checked_rem(dim) != Some(0) || !(1..=64).contains(&(data.len() / dim)) {
            return Err(invalid("일괄 검색 행 또는 차원 오류"));
        }
        let n = data.len() / dim;
        let cap = k
            .min(self.size()?)
            .checked_mul(n)
            .ok_or_else(|| invalid("결과 용량 초과"))?;
        let mut ids = vec![0; cap];
        let mut distances = vec![0.0; cap];
        let mut counts = vec![0; n];
        // C API가 두 출력 배열의 전체 용량과 행 수를 확인한 후에만 기록함
        check(unsafe {
            cve_index_search_batch(
                self.0.as_ptr(),
                data.as_ptr(),
                n,
                dim,
                k,
                ids.as_mut_ptr(),
                distances.as_mut_ptr(),
                cap,
                counts.as_mut_ptr(),
            )
        })?;
        let mut rows = ids.into_iter().zip(distances);
        Ok(counts
            .into_iter()
            .map(|count| rows.by_ref().take(count).collect())
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_queue_and_order() {
        assert!(bounded::<u32>(0, 1, Duration::ZERO).is_err());
        let (tx, mut batches) = bounded(3, 2, Duration::ZERO).unwrap();
        for n in [1, 2, 3] {
            tx.submit(n).unwrap()
        }
        assert!(matches!(tx.submit(4), Err(TrySendError::Full(4))));
        assert_eq!(batches.next(), Some(vec![1, 2]));
        drop(tx);
        assert_eq!(batches.next(), Some(vec![3]));
        assert_eq!(batches.next(), None);
        let mut idx = Index::new(2, crate::Metric::Cosine).unwrap();
        idx.add_batch(&[1., 0., 0., 1.], 2).unwrap();
        let input = [0., 1., 1., 0.];
        assert_eq!(
            idx.search_batch(&input, 2, 3).unwrap(),
            input
                .chunks(2)
                .map(|q| idx.search(q, 3).unwrap())
                .collect::<Vec<_>>()
        );
        assert!(idx.search_batch(&input, 0, 3).is_err());
        assert!(idx.search_batch(&input, 4, 2).is_err());
    }
    #[test]
    fn flushes_partial_batch_without_sender_close() {
        let (tx, mut batches) = bounded(4, 4, Duration::from_millis(1)).unwrap();
        tx.submit(1).unwrap();
        assert_eq!(batches.next(), Some(vec![1]));
        tx.submit(2).unwrap();
        drop(tx);
        assert_eq!(batches.next(), Some(vec![2]));
    }
}
