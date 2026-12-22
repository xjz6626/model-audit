use super::newapi::Channel;
use std::collections::{BTreeSet, HashSet};

#[derive(Debug, PartialEq)]
pub(super) enum SafeguardDecision {
    Allowed,
    BlockedLastChannel { uncovered: Vec<(String, String)> },
}

fn fields(s: &str) -> BTreeSet<&str> {
    s.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}
pub(super) fn check(
    target: &Channel,
    channels: &[Channel],
    open: &HashSet<i64>,
    min: usize,
) -> SafeguardDecision {
    let others: Vec<_> = channels
        .iter()
        .filter(|c| c.id != target.id && c.settings.status == 1 && !open.contains(&c.id))
        .map(|c| (fields(&c.group), fields(&c.models)))
        .collect();
    let models = fields(&target.models);
    let mut uncovered = vec![];
    for g in fields(&target.group) {
        for &m in &models {
            if others
                .iter()
                .filter(|(gs, ms)| gs.contains(g) && ms.contains(m))
                .take(min)
                .count()
                < min
            {
                uncovered.push((g.to_owned(), m.to_owned()));
            }
        }
    }
    if uncovered.is_empty() {
        SafeguardDecision::Allowed
    } else {
        SafeguardDecision::BlockedLastChannel { uncovered }
    }
}

#[test]
fn exact_pairs_and_distinct_alternatives() {
    use super::newapi::Settings;
    let channel = |id, groups: &str, models: &str, status| Channel {
        id,
        group: groups.into(),
        models: models.into(),
        settings: Settings {
            status,
            priority: 0,
        },
    };
    let rows = [
        channel(1, "a, b", "x,y,x", 1),
        channel(2, "a,b", "x", 1),
        channel(3, "a", "y", 1),
        channel(4, "b", "y", 2),
        channel(5, "b", "y", 1),
        channel(6, "b", "yy", 1),
    ];
    assert_eq!(
        check(&rows[0], &rows, &HashSet::from([5]), 1),
        SafeguardDecision::BlockedLastChannel {
            uncovered: vec![("b".into(), "y".into())]
        }
    );
    assert_eq!(
        check(&rows[0], &rows, &HashSet::new(), 1),
        SafeguardDecision::Allowed
    );
    assert!(
        matches!(check(&rows[0],&rows,&HashSet::new(),2),SafeguardDecision::BlockedLastChannel{uncovered} if uncovered.len()==4)
    );
}
