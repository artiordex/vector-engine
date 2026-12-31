// =============================================================================
// 파일명: topics.rs
// 경로: rust/src/topics.rs
// 목적: 밀집 유사도와 희소 주제 유사도를 결합하고 주제별 기여도를 계산함
// 작성자: AI전략팀
// 작성일: 2026-12-20
// 수정일: 2026-12-20
// =============================================================================

//! 주제 키는 앱이 발급한 코드이며 문서 본문이나 사용자 신호를 받지 않음
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// 양의 유한 가중치만 허용하며 키 순서는 결과에 영향을 주지 않음
pub type Topics = BTreeMap<String, f64>;

/// 접근 검사를 통과한 후보의 기존 코사인 점수와 주제 가중치임
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    pub id: String,
    pub dense: f64,
    pub clusters: Topics,
}

/// 0~1 사이 alpha로 희소 점수의 비중을 지정함
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schema: String,
    pub alpha: f64,
    pub query: Topics,
    pub rows: Vec<Candidate>,
}

/// 기여도의 합은 혼합 전 희소 코사인 유사도임
#[derive(Debug, Serialize)]
pub struct Match {
    pub id: String,
    pub score: f64,
    pub matched_clusters: Vec<(String, f64)>,
}

fn norm(v: &Topics) -> Result<f64, &'static str> {
    if v.len() > 256 {
        return Err("too_many_clusters");
    }
    let mut n = 0_f64;
    for (key, w) in v {
        if key.trim().is_empty()
            || key.len() > 128
            || key.chars().any(char::is_control)
            || !w.is_finite()
            || *w <= 0.0
            || *w > 1e12
        {
            return Err("invalid_cluster");
        }
        n = n.hypot(*w);
    }
    Ok(n)
}

/// 후보 자격과 순서의 소유자는 호출 앱임 빈 주제는 기존 점수를 유지하고 잘못된 입력은 일괄 거절함
pub fn score(request: Request) -> Result<Vec<Match>, &'static str> {
    if request.schema != "topic-score-v1"
        || !(0.0..=1.0).contains(&request.alpha)
        || request.rows.len() > 2048
    {
        return Err("invalid_request");
    }
    let q = norm(&request.query)?;
    let mut ids = HashSet::new();
    let mut output = Vec::new();
    for row in request.rows {
        if row.id.trim().is_empty()
            || row.id.len() > 1024
            || !ids.insert(row.id.clone())
            || !(-1.0..=1.0).contains(&row.dense)
        {
            return Err("invalid_candidate");
        }
        let c = norm(&row.clusters)?;
        let mut matched = Vec::new();
        let mut sum = 0.0;
        for (cluster, weight) in row.clusters {
            if let Some(a) = request.query.get(&cluster) {
                let contribution = (a / q) * (weight / c);
                matched.push((cluster, contribution));
                sum += contribution;
            }
        }
        matched.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        let score = if q == 0.0 || c == 0.0 {
            row.dense
        } else {
            (1.0 - request.alpha) * row.dense + request.alpha * sum.min(1.0)
        };
        output.push(Match {
            id: row.id,
            score,
            matched_clusters: matched,
        });
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mixed_score_and_evidence() {
        let req = |alpha| Request {
            schema: "topic-score-v1".into(),
            alpha,
            query: Topics::from([("A".into(), 3.), ("B".into(), 4.)]),
            rows: vec![
                Candidate {
                    id: "1".into(),
                    dense: 0.2,
                    clusters: Topics::from([("A".into(), 1.)]),
                },
                Candidate {
                    id: "2".into(),
                    dense: 0.7,
                    clusters: Topics::new(),
                },
                Candidate {
                    id: "3".into(),
                    dense: 0.4,
                    clusters: Topics::from([("C".into(), 1.)]),
                },
            ],
        };
        let matches = score(req(0.5)).unwrap();
        assert_eq!(matches[0].matched_clusters, vec![("A".into(), 0.6)]);
        assert!((matches[0].score - 0.4).abs() < 1e-9);
        assert_eq!(matches[1].score, 0.7);
        assert_eq!(matches[2].score, 0.2);
        assert!(score(req(f64::NAN)).is_err());
        assert!(norm(&Topics::from([("a".into(), -1.0)])).is_err());
    }
}
