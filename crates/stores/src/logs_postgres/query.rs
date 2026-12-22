use domain::hash_chain::{ChainEntry, GENESIS_HASH};
use std::collections::{HashMap, HashSet};

/// Bind `value` when present and push its `$n` clause (template `{}` = placeholder)
/// to every target clause list — shared by `search` and `history_page`.
pub(super) fn push_filter_clause<'a, T: tokio_postgres::types::ToSql + Sync>(
    args: &mut Vec<&'a (dyn tokio_postgres::types::ToSql + Sync)>,
    targets: &mut [&mut Vec<String>],
    value: Option<&'a T>,
    template: &str,
) {
    if let Some(v) = value {
        args.push(v);
        let clause = template.replace("{}", &args.len().to_string());
        for clauses in targets {
            clauses.push(clause.clone());
        }
    }
}

/// Order chained rows by linkage — the tip (row no other row points to), walk
/// prev_hash back to genesis, then reverse to genesis-first. A broken chain
/// stops the walk at the missing link; rows the walk never reaches (forked or
/// disconnected) are appended in id order so `Chain::verify` reports them.
/// Never panics, never hangs.
pub(super) fn order_by_linkage<T: Clone>(entries: Vec<ChainEntry<T>>) -> Vec<ChainEntry<T>> {
    if entries.is_empty() {
        return entries;
    }
    let by_hash: HashMap<&str, usize> = entries
        .iter()
        .enumerate()
        .map(|(i, e)| (e.hash.as_str(), i))
        .collect();
    let referenced: HashSet<&str> = entries.iter().map(|e| e.prev_hash.as_str()).collect();
    let Some(tip) = entries
        .iter()
        .position(|e| !referenced.contains(e.hash.as_str()))
    else {
        // every row is referenced (a cycle): keep the id order and let
        // verify() report the broken chain.
        return entries;
    };
    let mut walk = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut current = entries[tip].hash.as_str();
    loop {
        if !seen.insert(current) {
            break;
        }
        let Some(&i) = by_hash.get(current) else {
            break;
        };
        walk.push(i);
        if entries[i].prev_hash == GENESIS_HASH {
            break;
        }
        current = entries[i].prev_hash.as_str();
    }
    let reachable: HashSet<usize> = walk.iter().copied().collect();
    let mut out: Vec<ChainEntry<T>> = walk.iter().rev().map(|&i| entries[i].clone()).collect();
    for (i, entry) in entries.into_iter().enumerate() {
        if !reachable.contains(&i) {
            out.push(entry);
        }
    }
    out
}
