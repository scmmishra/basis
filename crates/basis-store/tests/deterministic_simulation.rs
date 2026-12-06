use std::collections::{BTreeMap, BTreeSet, VecDeque};

use basis_core::{Cell, CellId, Hash, Provenance, Receipt};
use basis_store::{BasisStore, QueryFilter};
use tempfile::TempDir;

/// Deterministic SplitMix64 PRNG for reproducible simulation traces.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

fn receipt_for(input_hash: Hash, step: usize) -> Receipt {
    Receipt {
        oracle: format!("oracle_{}", step % 3),
        oracle_hash: Hash::of(format!("oracle-def-{}", step % 3).as_bytes()),
        input_hash,
        timestamp: 1_700_000_000 + step as u64,
        output_summary: format!("passed at step {step}"),
    }
}

fn transitive_ancestors(root: CellId, cells: &BTreeMap<CellId, Cell>) -> BTreeSet<CellId> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    if let Some(cell) = cells.get(&root) {
        for &dep in cell.depends_on() {
            if visited.insert(dep) {
                queue.push_back(dep);
            }
        }
    }
    while let Some(curr) = queue.pop_front() {
        if let Some(cell) = cells.get(&curr) {
            for &dep in cell.depends_on() {
                if visited.insert(dep) {
                    queue.push_back(dep);
                }
            }
        }
    }
    visited
}

/// Verifies all global Truth Engine invariants against the active timeline after every step.
fn assert_global_invariants(store: &BasisStore, seed: u64, step: usize) {
    let all_cells = store.query(&QueryFilter::all()).unwrap();
    let snapshot = store.active_snapshot();

    assert_eq!(
        all_cells.len(),
        snapshot.len(),
        "seed={seed} step={step}: query(all) count diverges from active_snapshot"
    );

    let cell_map: BTreeMap<CellId, Cell> = all_cells.iter().map(|c| (c.id(), c.clone())).collect();

    for (cid, cell) in &cell_map {
        // 1. Structural & hash integrity + exact snapshot binding.
        assert!(
            cell.validate().is_ok(),
            "seed={seed} step={step}: cell {cid} failed validate()"
        );
        assert_eq!(
            snapshot.get(cid),
            Some(&cell.hash()),
            "seed={seed} step={step}: snapshot hash mismatch for {cid}"
        );

        // 2. Exact Verified <-> Receipt biconditional.
        assert_eq!(
            cell.provenance() == Provenance::Verified,
            cell.receipt().is_some(),
            "seed={seed} step={step}: receipt invariant violated on {cid}"
        );

        // 3. Blob existence and content-address integrity.
        let blob = store.read_blob(cell.payload_ref()).unwrap_or_else(|e| {
            panic!("seed={seed} step={step}: missing/corrupt blob for {cid}: {e}")
        });
        assert_eq!(
            basis_core::BlobHash::of_bytes(&blob),
            cell.payload_ref(),
            "seed={seed} step={step}: blob hash mismatch for {cid}"
        );

        // 4. Graph closure: every depends_on edge resolves inside the active timeline.
        for &dep in cell.depends_on() {
            assert!(
                cell_map.contains_key(&dep),
                "seed={seed} step={step}: dangling dependency {dep} referenced by {cid}"
            );
        }

        // 5. Truth invariant: NO Verified cell may ever have a Stale transitive ancestor.
        if cell.provenance() == Provenance::Verified {
            for ancestor_id in transitive_ancestors(*cid, &cell_map) {
                let ancestor = &cell_map[&ancestor_id];
                assert_ne!(
                    ancestor.provenance(),
                    Provenance::Stale,
                    "seed={seed} step={step}: Verified cell {cid} has Stale ancestor {ancestor_id}!"
                );
            }
        }
    }

    // 6. Stale frontier exactness: must equal { c | Stale(c) && forall d in deps(c): !Stale(d) }.
    let expected_frontier: Vec<CellId> = cell_map
        .iter()
        .filter(|(_, cell)| {
            cell.provenance() == Provenance::Stale
                && !cell
                    .depends_on()
                    .iter()
                    .any(|d| cell_map[d].provenance() == Provenance::Stale)
        })
        .map(|(&cid, _)| cid)
        .collect();
    let actual_frontier: Vec<CellId> = store
        .query(&QueryFilter::stale_frontier())
        .unwrap()
        .into_iter()
        .map(|c| c.id())
        .collect();
    assert_eq!(
        actual_frontier, expected_frontier,
        "seed={seed} step={step}: stale_frontier query mismatch"
    );
}

#[test]
fn deterministic_simulation_verifies_truth_engine_gc_merges_and_crash_recovery() {
    let mut total_merges_succeeded = 0usize;
    let mut total_merges_rejected = 0usize;
    let mut total_crashes_recovered = 0usize;
    let mut total_gc_runs = 0usize;
    let mut total_promotions = 0usize;
    let mut total_invalidations = 0usize;

    for seed in 1u64..=8 {
        let dir = TempDir::new().unwrap();
        let mut store = BasisStore::open(dir.path()).unwrap();
        let mut rng = Rng::new(seed.wrapping_mul(0x517C_C1B7_2722_0A95));

        let mut next_branch_id = 0usize;
        let mut next_pin_id = 0usize;
        let mut pinned_snapshots: Vec<(String, BTreeMap<CellId, Hash>)> = Vec::new();
        let mut lineage_children: BTreeMap<String, Vec<String>> = BTreeMap::new();

        for step in 0..100 {
            let active_cells: Vec<CellId> = store.active_snapshot().keys().copied().collect();
            let op = rng.usize(100);

            match op {
                // put_observed (14%)
                0..=13 => {
                    let key = Some(format!("obs:k{}", rng.usize(6)));
                    let payload = format!("obs-val-s{seed}-t{step}-v{}", rng.usize(5));
                    let _ = store.put_observed(key, payload.as_bytes(), vec![]).unwrap();
                }
                // put_asserted (5%)
                14..=18 => {
                    let key = Some(format!("assert:k{}", rng.usize(4)));
                    let payload = format!("user-req-{}", rng.usize(5));
                    let _ = store.put_asserted(key, payload.as_bytes()).unwrap();
                }
                // get (15%)
                19..=33 => {
                    if !active_cells.is_empty() {
                        let cid = active_cells[rng.usize(active_cells.len())];
                        let _ = store.get(cid).unwrap();
                    }
                }
                // put (16%)
                34..=49 => {
                    let key = Some(format!("inf:k{}", rng.usize(8)));
                    let payload = format!("inferred-s{seed}-v{}", rng.usize(10));
                    let before_verified = store
                        .active_snapshot()
                        .keys()
                        .filter_map(|&cid| store.peek(cid))
                        .find(|c| {
                            c.provenance() == Provenance::Verified
                                && c.key() == key.as_deref()
                                && c.payload_ref() == basis_core::BlobHash::of_bytes(payload.as_bytes())
                        })
                        .cloned();

                    let written = store.put(key, payload.as_bytes()).unwrap();
                    // If we re-put an identical Verified cell, its Receipt must survive.
                    if let Some(prev) = before_verified {
                        if prev.id() == written.id() {
                            assert_eq!(written.provenance(), Provenance::Verified);
                            assert_eq!(written.receipt(), prev.receipt());
                        }
                    }
                }
                // reset_read_set (5%)
                50..=54 => {
                    store.reset_read_set();
                }
                // promote (14%)
                55..=68 => {
                    if !active_cells.is_empty() {
                        let cid = active_cells[rng.usize(active_cells.len())];
                        let cell = store.peek(cid).unwrap().clone();
                        let use_valid_hash = rng.usize(5) != 0;
                        let input_hash = if use_valid_hash {
                            cell.hash()
                        } else {
                            Hash::of(b"forged-input")
                        };
                        let res = store.promote(cid, receipt_for(input_hash, step));
                        if res.is_ok() {
                            total_promotions += 1;
                            assert!(use_valid_hash);
                        }
                    }
                }
                // invalidate (7%)
                69..=75 => {
                    if !active_cells.is_empty() {
                        let cid = active_cells[rng.usize(active_cells.len())];
                        let invalidated = store.invalidate(cid).unwrap();
                        total_invalidations += 1;
                        for icid in invalidated {
                            let c = store.peek(icid).unwrap();
                            assert_eq!(c.provenance(), Provenance::Stale);
                            assert!(c.receipt().is_none());
                        }
                    }
                }
                // update_observed (6%)
                76..=81 => {
                    let observed_ids: Vec<CellId> = active_cells
                        .iter()
                        .copied()
                        .filter(|&cid| {
                            store
                                .peek(cid)
                                .is_some_and(|c| c.provenance() == Provenance::Observed)
                        })
                        .collect();
                    if !observed_ids.is_empty() {
                        let cid = observed_ids[rng.usize(observed_ids.len())];
                        let new_payload = format!("updated-obs-v{}", rng.usize(6));
                        let _ = store.update_observed(cid, new_payload.as_bytes()).unwrap();
                    }
                }
                // fork (6%) — switch into the new child half the time so branches accumulate real work
                82..=87 => {
                    let parent_name = store.active_timeline().name().to_owned();
                    let branch_name = format!("b_{seed}_{next_branch_id}");
                    next_branch_id += 1;
                    if store.fork(&branch_name).is_ok() {
                        lineage_children
                            .entry(parent_name)
                            .or_default()
                            .push(branch_name.clone());
                        if rng.usize(2) == 0 {
                            let _ = store.checkout(&branch_name).unwrap();
                        }
                    }
                }
                // checkout (4%)
                88..=91 => {
                    let timelines = store.list_timelines().unwrap();
                    let target = &timelines[rng.usize(timelines.len())];
                    let _ = store.checkout(target).unwrap();
                }
                // merge child into active timeline (4%)
                92..=95 => {
                    let active_name = store.active_timeline().name().to_owned();
                    let children = lineage_children
                        .get(&active_name)
                        .cloned()
                        .unwrap_or_default();
                    let live: BTreeSet<String> =
                        store.list_timelines().unwrap().into_iter().collect();
                    let live_children: Vec<String> = children
                        .into_iter()
                        .filter(|c| live.contains(c))
                        .collect();
                    if !live_children.is_empty() {
                        let child = &live_children[rng.usize(live_children.len())];
                        match store.merge(child) {
                            Ok(_) => total_merges_succeeded += 1,
                            Err(_) => total_merges_rejected += 1,
                        }
                    }
                }
                // drop non-active timeline or pin/unpin + gc (2%)
                96..=97 => {
                    let active_name = store.active_timeline().name().to_owned();
                    let timelines = store.list_timelines().unwrap();
                    let droppable: Vec<String> = timelines
                        .into_iter()
                        .filter(|t| t != &active_name && t != "main")
                        .collect();
                    if !droppable.is_empty() && rng.usize(2) == 0 {
                        let drop_target = &droppable[rng.usize(droppable.len())];
                        store.drop_timeline(drop_target).unwrap();
                    } else if rng.usize(2) == 0 {
                        let pin_name = format!("pin_{seed}_{next_pin_id}");
                        next_pin_id += 1;
                        store.pin_audit_snapshot(&pin_name).unwrap();
                        pinned_snapshots.push((pin_name, store.active_snapshot().clone()));
                    } else if let Some((pin_name, _)) = pinned_snapshots.pop() {
                        let _ = store.unpin_audit_snapshot(&pin_name).unwrap();
                    }

                    let _ = store.gc().unwrap();
                    total_gc_runs += 1;

                    // Verify every blob in every active timeline survives GC.
                    for &cid in store.active_snapshot().keys() {
                        let cell = store.peek(cid).unwrap();
                        assert!(store.blob_store().exists(cell.payload_ref()));
                    }
                }
                // simulated crash + reopen from disk (2%)
                _ => {
                    let pre_active = store.active_timeline().clone();
                    let pre_timelines = store.list_timelines().unwrap();
                    let pre_snapshot = store.active_snapshot().clone();
                    let pre_cells = store.query(&QueryFilter::all()).unwrap();

                    drop(store);
                    store = BasisStore::open(dir.path()).unwrap();
                    total_crashes_recovered += 1;

                    assert_eq!(store.active_timeline(), &pre_active);
                    assert_eq!(store.list_timelines().unwrap(), pre_timelines);
                    assert_eq!(store.active_snapshot(), &pre_snapshot);
                    assert_eq!(store.query(&QueryFilter::all()).unwrap(), pre_cells);
                }
            }

            assert_global_invariants(&store, seed, step);
        }
    }

    // Prove the simulation actually exercised every critical subsystem meaningfully.
    assert!(total_promotions > 30, "too few promotions: {total_promotions}");
    assert!(total_invalidations > 20, "too few invalidations: {total_invalidations}");
    assert!(
        total_merges_succeeded > 0 && total_merges_rejected > 0,
        "merges not thoroughly exercised: ok={total_merges_succeeded}, err={total_merges_rejected}"
    );
    assert!(total_crashes_recovered >= 5, "too few crashes recovered: {total_crashes_recovered}");
    assert!(total_gc_runs >= 5, "too few GC runs: {total_gc_runs}");
}

/// Focused DST specifically driving multi-branch fork -> edit/promote/invalidate -> merge
/// cycles to prove BOTH successful merges and conflict/staleness rejections uphold all invariants.
#[test]
fn deterministic_simulation_multi_branch_merge_and_conflict_cycles() {
    let mut succeeded = 0usize;
    let mut rejected = 0usize;

    for seed in 1u64..=10 {
        let dir = TempDir::new().unwrap();
        let mut store = BasisStore::open(dir.path()).unwrap();
        let mut rng = Rng::new(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));

        // Seed main with 2 observed roots.
        let r1 = store
            .put_observed(Some("file:a".to_owned()), b"a-v0", vec![])
            .unwrap();
        let r2 = store
            .put_observed(Some("file:b".to_owned()), b"b-v0", vec![])
            .unwrap();
        let _ = store.get(r1.id()).unwrap();
        let d1 = store.put(Some("base:a".to_owned()), b"derived-a").unwrap();
        let _ = store.promote(d1.id(), receipt_for(d1.hash(), 0)).unwrap();

        for round in 0..20 {
            let branch = format!("br_{seed}_{round}");
            store.fork(&branch).unwrap();
            store.checkout(&branch).unwrap();

            // Randomly either mutate a root on the branch, write + verify a new target,
            // or leave an unverified Inferred cell.
            let mode = rng.usize(4);
            match mode {
                0 => {
                    // Clean branch: read r2, put + verify new cell.
                    store.reset_read_set();
                    let _ = store.get(r2.id()).unwrap();
                    let c = store
                        .put(
                            Some(format!("out:{round}")),
                            format!("clean-{seed}-{round}").as_bytes(),
                        )
                        .unwrap();
                    let _ = store.promote(c.id(), receipt_for(c.hash(), round)).unwrap();
                }
                1 => {
                    // Edit root r1 on branch (cascading Stale to inherited d1) + fresh Verified replacement.
                    if store.peek(r1.id()).is_some_and(|c| c.provenance() == Provenance::Observed) {
                        let _ = store
                            .update_observed(r1.id(), format!("a-v{round}").as_bytes())
                            .unwrap();
                    }
                    store.reset_read_set();
                    let _ = store.get(r1.id()).unwrap();
                    let c = store
                        .put(
                            Some(format!("rebuilt:{round}")),
                            format!("rebuilt-{seed}-{round}").as_bytes(),
                        )
                        .unwrap();
                    let _ = store.promote(c.id(), receipt_for(c.hash(), round)).unwrap();
                }
                2 => {
                    // Unverified Inferred cell -> merge MUST reject.
                    store.reset_read_set();
                    let _ = store.get(r2.id()).unwrap();
                    let _ = store
                        .put(
                            Some(format!("draft:{round}")),
                            format!("draft-{seed}-{round}").as_bytes(),
                        )
                        .unwrap();
                }
                _ => {
                    // Concurrent parent conflict: promote or update on branch, then mutate same cell on main.
                    if store.peek(r2.id()).is_some_and(|c| c.provenance() == Provenance::Observed) {
                        let _ = store
                            .update_observed(r2.id(), format!("b-br-{round}").as_bytes())
                            .unwrap();
                    }
                    store.reset_read_set();
                    let _ = store.get(r2.id()).unwrap();
                    let c = store
                        .put(
                            Some(format!("conflict:{round}")),
                            format!("c-{seed}-{round}").as_bytes(),
                        )
                        .unwrap();
                    let _ = store.promote(c.id(), receipt_for(c.hash(), round)).unwrap();
                }
            }

            store.checkout("main").unwrap();
            if mode == 3 && store.peek(r2.id()).is_some_and(|c| c.provenance() == Provenance::Observed) {
                let _ = store
                    .update_observed(r2.id(), format!("b-main-{round}").as_bytes())
                    .unwrap();
            }

            match store.merge(&branch) {
                Ok(_) => {
                    succeeded += 1;
                    // Mode 2 (unverified Inferred) MUST NEVER succeed!
                    assert_ne!(mode, 2, "unverified branch unexpectedly merged!");
                }
                Err(_) => {
                    rejected += 1;
                }
            }

            assert_global_invariants(&store, seed, round);
        }
    }

    assert!(succeeded >= 40, "expected many successful merges, got {succeeded}");
    assert!(rejected >= 40, "expected many rejected merges, got {rejected}");
}
