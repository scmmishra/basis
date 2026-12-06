use std::fs;

use basis_core::{Hash, Provenance, Receipt};
use basis_store::{BasisStore, QueryFilter, StoreError};
use tempfile::TempDir;

fn receipt_for(input_hash: Hash, oracle: &str) -> Receipt {
    Receipt {
        oracle: oracle.to_owned(),
        oracle_hash: Hash::of(format!("oracle-def:{oracle}").as_bytes()),
        input_hash,
        timestamp: 1_700_000_123,
        output_summary: "passed".to_owned(),
    }
}

// ---------------------------------------------------------------------------
// 1. Auto-dependency tracking: get() -> put()
// ---------------------------------------------------------------------------

#[test]
fn get_then_put_automatically_links_depends_on_and_respects_turn_reset() {
    let dir = TempDir::new().unwrap();
    let mut store = BasisStore::open(dir.path()).unwrap();

    let obs_a = store
        .put_observed(Some("file:a.rs".to_owned()), b"fn a() {}", vec![])
        .unwrap();
    let obs_b = store
        .put_observed(Some("file:b.rs".to_owned()), b"fn b() {}", vec![])
        .unwrap();

    // Turn 1: read both observed cells, then put an inferred cell.
    store.reset_read_set();
    let _ = store.get(obs_a.id()).unwrap();
    let _ = store.get(obs_b.id()).unwrap();
    assert_eq!(store.read_set().len(), 2);

    let inferred = store
        .put(Some("plan:refactor".to_owned()), b"combine a and b")
        .unwrap();
    assert_eq!(inferred.provenance(), Provenance::Inferred);

    let mut expected_deps = vec![obs_a.id(), obs_b.id()];
    expected_deps.sort();
    assert_eq!(inferred.depends_on(), expected_deps.as_slice());

    // Turn 2: reset read set; new put without reads has no dependencies.
    store.reset_read_set();
    let independent = store
        .put(Some("note:standalone".to_owned()), b"no upstream reads")
        .unwrap();
    assert!(independent.depends_on().is_empty());

    // peek() must not pollute read_set.
    assert!(store.peek(obs_a.id()).is_some());
    assert!(store.read_set().is_empty());
}

// ---------------------------------------------------------------------------
// 2. Staleness cascade across a 3-hop chain + Receipt revocation
// ---------------------------------------------------------------------------

#[test]
fn invalidating_root_observed_cell_cascades_stale_three_hops_and_strips_receipt() {
    let dir = TempDir::new().unwrap();
    let mut store = BasisStore::open(dir.path()).unwrap();

    // Root: Observed cell
    let root = store
        .put_observed(Some("src:config".to_owned()), b"timeout = 10", vec![])
        .unwrap();

    // Hop 1: Inferred cell depending on root
    store.reset_read_set();
    let _ = store.get(root.id()).unwrap();
    let hop1 = store
        .put(Some("analysis:timeout".to_owned()), b"timeout is 10s")
        .unwrap();
    assert_eq!(hop1.depends_on(), &[root.id()]);

    // Hop 2: Inferred -> Verified cell depending on hop 1
    store.reset_read_set();
    let _ = store.get(hop1.id()).unwrap();
    let hop2_inferred = store
        .put(Some("patch:client".to_owned()), b"set timeout 10s")
        .unwrap();
    let hop2_verified = store
        .promote(
            hop2_inferred.id(),
            receipt_for(hop2_inferred.hash(), "cargo_test"),
        )
        .unwrap();
    assert_eq!(hop2_verified.provenance(), Provenance::Verified);
    assert!(hop2_verified.receipt().is_some());

    // Hop 3: Verified cell depending on hop 2
    store.reset_read_set();
    let _ = store.get(hop2_verified.id()).unwrap();
    let hop3_inferred = store
        .put(Some("release:notes".to_owned()), b"ready with 10s timeout")
        .unwrap();
    let hop3_verified = store
        .promote(
            hop3_inferred.id(),
            receipt_for(hop3_inferred.hash(), "release_check"),
        )
        .unwrap();
    assert_eq!(hop3_verified.provenance(), Provenance::Verified);
    assert!(hop3_verified.receipt().is_some());

    // Invalidate root -> cascades Stale across all 3 hops and strips receipts.
    let invalidated = store.invalidate(root.id()).unwrap();
    assert_eq!(invalidated.len(), 4);
    assert!(invalidated.contains(&root.id()));
    assert!(invalidated.contains(&hop1.id()));
    assert!(invalidated.contains(&hop2_verified.id()));
    assert!(invalidated.contains(&hop3_verified.id()));

    for cid in [root.id(), hop1.id(), hop2_verified.id(), hop3_verified.id()] {
        let cell = store.peek(cid).unwrap();
        assert_eq!(cell.provenance(), Provenance::Stale);
        assert!(cell.receipt().is_none());
        assert!(cell.validate().is_ok());
    }

    // Stale frontier should contain ONLY the root cause (root), not its downstream dependents.
    let frontier = store.query(&QueryFilter::stale_frontier()).unwrap();
    assert_eq!(frontier.len(), 1);
    assert_eq!(frontier[0].id(), root.id());
}

#[test]
fn mutating_root_observed_cell_cascades_stale_three_hops_and_keeps_root_observed() {
    let dir = TempDir::new().unwrap();
    let mut store = BasisStore::open(dir.path()).unwrap();

    let root = store
        .put_observed(Some("file:lib.rs".to_owned()), b"v1", vec![])
        .unwrap();

    store.reset_read_set();
    let _ = store.get(root.id()).unwrap();
    let hop1 = store.put(Some("hop1".to_owned()), b"derived-1").unwrap();

    store.reset_read_set();
    let _ = store.get(hop1.id()).unwrap();
    let hop2 = store.put(Some("hop2".to_owned()), b"derived-2").unwrap();
    let hop2 = store
        .promote(hop2.id(), receipt_for(hop2.hash(), "unit_tests"))
        .unwrap();
    assert_eq!(hop2.provenance(), Provenance::Verified);
    assert!(hop2.receipt().is_some());

    store.reset_read_set();
    let _ = store.get(hop2.id()).unwrap();
    let hop3 = store.put(Some("hop3".to_owned()), b"derived-3").unwrap();

    // Mutate root Observed cell to v2.
    let (updated_root, stale_deps) = store.update_observed(root.id(), b"v2").unwrap();
    assert_eq!(updated_root.id(), root.id());
    assert_eq!(updated_root.provenance(), Provenance::Observed);
    assert_eq!(store.read_blob(updated_root.payload_ref()).unwrap(), b"v2");
    assert_eq!(stale_deps.len(), 3);

    for cid in [hop1.id(), hop2.id(), hop3.id()] {
        let cell = store.peek(cid).unwrap();
        assert_eq!(cell.provenance(), Provenance::Stale);
        assert!(cell.receipt().is_none());
    }

    // Frontier is hop1 (root is fresh Observed; hop1 has no Stale parent).
    let frontier = store.query(&QueryFilter::stale_frontier()).unwrap();
    assert_eq!(frontier.len(), 1);
    assert_eq!(frontier[0].id(), hop1.id());
}

// ---------------------------------------------------------------------------
// 3. Promotion & Merge gates
// ---------------------------------------------------------------------------

#[test]
fn merge_rejects_inferred_or_stale_and_succeeds_when_verified() {
    let dir = TempDir::new().unwrap();
    let mut store = BasisStore::open(dir.path()).unwrap();

    let base_obs = store
        .put_observed(Some("src:main.rs".to_owned()), b"fn main() {}", vec![])
        .unwrap();

    // Branch 1: target cell starts Inferred -> merge must fail -> promote -> merge succeeds.
    store.fork("feat-a").unwrap();
    store.checkout("feat-a").unwrap();

    let _ = store.get(base_obs.id()).unwrap();
    let draft = store
        .put(Some("fix:rate-limiter".to_owned()), b"init bucket = cap")
        .unwrap();

    store.checkout("main").unwrap();
    let err = store.merge("feat-a").unwrap_err();
    assert!(matches!(err, StoreError::MergeGateFailed { .. }));

    // Also rejected by explicit target merge while still Inferred.
    let err = store.merge_with_targets("feat-a", &[draft.id()]).unwrap_err();
    assert!(matches!(err, StoreError::MergeGateFailed { .. }));

    // Promote on feat-a with a valid receipt.
    store.checkout("feat-a").unwrap();

    // Receipt with wrong input_hash must be rejected.
    let bad_receipt = receipt_for(Hash::of(b"wrong-cell"), "cargo_test");
    assert!(matches!(
        store.promote(draft.id(), bad_receipt),
        Err(StoreError::InvalidPromotion { .. })
    ));

    let verified = store
        .promote(draft.id(), receipt_for(draft.hash(), "cargo_test"))
        .unwrap();
    assert_eq!(verified.provenance(), Provenance::Verified);

    // Switch back to main and merge -> succeeds!
    store.checkout("main").unwrap();
    let report = store.merge("feat-a").unwrap();
    assert_eq!(report.merged_cells, vec![draft.id()]);
    let merged_cell = store.peek(draft.id()).unwrap();
    assert_eq!(merged_cell.provenance(), Provenance::Verified);
    assert!(merged_cell.receipt().is_some());

    // Branch 2: Verified cell becomes Stale -> merge must fail.
    store.fork("feat-stale").unwrap();
    store.checkout("feat-stale").unwrap();
    let _ = store.get(base_obs.id()).unwrap();
    let c2 = store
        .put(Some("fix:cache".to_owned()), b"add lru cache")
        .unwrap();
    let _ = store
        .promote(c2.id(), receipt_for(c2.hash(), "cargo_test"))
        .unwrap();
    // Invalidate base_obs on feat-stale -> c2 cascades to Stale and loses receipt.
    let _ = store.invalidate(base_obs.id()).unwrap();
    assert_eq!(store.peek(c2.id()).unwrap().provenance(), Provenance::Stale);
    assert!(store.peek(c2.id()).unwrap().receipt().is_none());

    store.checkout("main").unwrap();
    let err = store.merge("feat-stale").unwrap_err();
    assert!(matches!(err, StoreError::MergeGateFailed { .. }));
    let err = store
        .merge_with_targets("feat-stale", &[c2.id()])
        .unwrap_err();
    assert!(matches!(err, StoreError::MergeGateFailed { .. }));

    // Branch 3: Post-fork invalidation on parent (`main`) must also block merging a stale-dependent branch.
    store.fork("feat-parent-stale").unwrap();
    store.checkout("feat-parent-stale").unwrap();
    let _ = store.get(base_obs.id()).unwrap();
    let c3 = store
        .put(Some("fix:metrics".to_owned()), b"emit counter")
        .unwrap();
    let _ = store
        .promote(c3.id(), receipt_for(c3.hash(), "cargo_test"))
        .unwrap();

    store.checkout("main").unwrap();
    let _ = store.invalidate(base_obs.id()).unwrap();

    let err = store.merge("feat-parent-stale").unwrap_err();
    assert!(matches!(err, StoreError::MergeGateFailed { .. }));
}

// ---------------------------------------------------------------------------
// 4. Query filters & search index
// ---------------------------------------------------------------------------

#[test]
fn query_supports_ancestors_descendants_key_prefix_and_text_search() {
    let dir = TempDir::new().unwrap();
    let mut store = BasisStore::open(dir.path()).unwrap();

    let root = store
        .put_asserted(
            Some("req:transport".to_owned()),
            b"Use Server-Sent Events (SSE) over HTTP",
        )
        .unwrap();

    store.reset_read_set();
    let _ = store.get(root.id()).unwrap();
    let mid = store
        .put(
            Some("decision:transport".to_owned()),
            b"SSE endpoint at /events",
        )
        .unwrap();

    store.reset_read_set();
    let _ = store.get(mid.id()).unwrap();
    let leaf = store
        .put(
            Some("decision:retry".to_owned()),
            b"Reconnect backoff 250ms",
        )
        .unwrap();

    let ancestors = store.query(&QueryFilter::ancestors(leaf.id())).unwrap();
    assert_eq!(ancestors.len(), 2);
    assert!(ancestors.iter().any(|c| c.id() == root.id()));
    assert!(ancestors.iter().any(|c| c.id() == mid.id()));

    let descendants = store.query(&QueryFilter::descendants(root.id())).unwrap();
    assert_eq!(descendants.len(), 2);
    assert!(descendants.iter().any(|c| c.id() == mid.id()));
    assert!(descendants.iter().any(|c| c.id() == leaf.id()));

    let decisions = store.query(&QueryFilter::key_prefix("decision:")).unwrap();
    assert_eq!(decisions.len(), 2);

    // Case-insensitive substring search against payload & key.
    let sse_matches = store.query(&QueryFilter::text_contains("sse")).unwrap();
    assert_eq!(sse_matches.len(), 2);
    assert!(sse_matches.iter().any(|c| c.id() == root.id()));
    assert!(sse_matches.iter().any(|c| c.id() == mid.id()));

    // Combined filter: key_prefix AND text_contains.
    let combined = store
        .query(&QueryFilter {
            key_prefix: Some("decision:".to_owned()),
            text_contains: Some("sse".to_owned()),
            ..QueryFilter::default()
        })
        .unwrap();
    assert_eq!(combined.len(), 1);
    assert_eq!(combined[0].id(), mid.id());
}

// ---------------------------------------------------------------------------
// 5. Blob deduplication, integrity check, and GC with pinned audit snapshots
// ---------------------------------------------------------------------------

#[test]
fn blob_deduplication_corruption_detection_and_gc_with_audit_pins() {
    let dir = TempDir::new().unwrap();
    let mut store = BasisStore::open(dir.path()).unwrap();

    let keep = store
        .put_asserted(Some("keep".to_owned()), b"shared-payload")
        .unwrap();
    let dup = store
        .put_observed(Some("dup".to_owned()), b"shared-payload", vec![])
        .unwrap();
    assert_eq!(keep.payload_ref(), dup.payload_ref());

    // Create an unmerged fork with two blobs: one pinned in an audit snapshot, one unpinned.
    store.fork("ephemeral").unwrap();
    store.checkout("ephemeral").unwrap();
    let pinned_cell = store
        .put(Some("audit:cell".to_owned()), b"pinned-audit-blob")
        .unwrap();
    store.pin_audit_snapshot("audit-turn-1").unwrap();

    let unpinned_cell = store
        .put(Some("temp:cell".to_owned()), b"ephemeral-only-blob")
        .unwrap();

    // Switch back to main and drop the unmerged fork.
    store.checkout("main").unwrap();
    store.drop_timeline("ephemeral").unwrap();

    // GC must sweep unpinned_cell's blob, while retaining keep/dup AND pinned_cell!
    let report = store.gc().unwrap();
    assert_eq!(report.swept_blobs, 1);
    assert!(store.blob_store().exists(keep.payload_ref()));
    assert!(store.blob_store().exists(pinned_cell.payload_ref()));
    assert!(!store.blob_store().exists(unpinned_cell.payload_ref()));

    // Unpin the audit snapshot; next GC sweeps pinned_cell's blob too.
    assert!(store.unpin_audit_snapshot("audit-turn-1").unwrap());
    let report2 = store.gc().unwrap();
    assert_eq!(report2.swept_blobs, 1);
    assert!(!store.blob_store().exists(pinned_cell.payload_ref()));
    assert!(store.blob_store().exists(keep.payload_ref()));

    // Corrupting a blob on disk must be detected on read.
    let hex = keep.payload_ref().to_string();
    let blob_path = store.blob_store().root().join(&hex[0..2]).join(&hex);
    fs::write(&blob_path, b"corrupted-bytes").unwrap();
    assert!(matches!(
        store.read_blob(keep.payload_ref()),
        Err(StoreError::BlobCorruption { .. })
    ));
}

// ---------------------------------------------------------------------------
// 6. Crash recovery: drop store and reopen from the same directory on disk
// ---------------------------------------------------------------------------

#[test]
fn crash_recovery_reopens_all_cells_timelines_receipts_and_blobs_intact() {
    let dir = TempDir::new().unwrap();

    let (root_id, verified_id, verified_receipt, branch_cell_id, root_blob, branch_blob);
    {
        let mut store = BasisStore::open(dir.path()).unwrap();

        let root = store
            .put_observed(Some("obs:file".to_owned()), b"hello basis", vec![])
            .unwrap();
        root_id = root.id();
        root_blob = root.payload_ref();

        store.reset_read_set();
        let _ = store.get(root.id()).unwrap();
        let inf = store
            .put(Some("inf:summary".to_owned()), b"summary of hello basis")
            .unwrap();
        let receipt = receipt_for(inf.hash(), "summary_oracle");
        let verified = store.promote(inf.id(), receipt.clone()).unwrap();
        verified_id = verified.id();
        verified_receipt = receipt;

        store.fork("experiment").unwrap();
        store.checkout("experiment").unwrap();

        let _ = store.get(verified_id).unwrap();
        let branch_cell = store
            .put(Some("exp:idea".to_owned()), b"experimental payload")
            .unwrap();
        branch_cell_id = branch_cell.id();
        branch_blob = branch_cell.payload_ref();

        store.pin_audit_snapshot("before-crash").unwrap();
        // Drop store here (simulating crash/restart).
    }

    // Reopen from disk.
    let mut reopened = BasisStore::open(dir.path()).unwrap();

    // Active timeline pointer survived restart.
    assert_eq!(reopened.active_timeline().name(), "experiment");
    assert_eq!(reopened.active_timeline().parent(), Some("main"));
    assert_eq!(
        reopened.list_timelines().unwrap(),
        vec!["experiment".to_owned(), "main".to_owned()]
    );

    // All cells and blobs on `experiment` are intact.
    let rec_branch = reopened.peek(branch_cell_id).unwrap();
    assert_eq!(rec_branch.provenance(), Provenance::Inferred);
    assert_eq!(rec_branch.depends_on(), &[verified_id]);
    assert_eq!(
        reopened.read_blob(branch_blob).unwrap(),
        b"experimental payload"
    );

    // Search index and graph queries work immediately after reopen.
    let found = reopened
        .query(&QueryFilter::text_contains("experimental"))
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id(), branch_cell_id);

    // Switch to `main` and verify cells, receipts, and blobs are intact.
    reopened.checkout("main").unwrap();
    assert!(reopened.peek(branch_cell_id).is_none());

    let rec_root = reopened.peek(root_id).unwrap();
    assert_eq!(rec_root.provenance(), Provenance::Observed);
    assert_eq!(reopened.read_blob(root_blob).unwrap(), b"hello basis");

    let rec_verified = reopened.peek(verified_id).unwrap();
    assert_eq!(rec_verified.provenance(), Provenance::Verified);
    assert_eq!(rec_verified.receipt(), Some(&verified_receipt));
    assert_eq!(rec_verified.depends_on(), &[root_id]);
    assert!(rec_verified.validate().is_ok());
}

// ---------------------------------------------------------------------------
// 7. Regression tests for review fixes (#1, #2, #4, #6)
// ---------------------------------------------------------------------------

#[test]
fn merge_rejects_both_sides_conflict_and_advances_base_snapshot() {
    let dir = TempDir::new().unwrap();
    let mut store = BasisStore::open(dir.path()).unwrap();

    // Branch promotes Observed cell O -> Verified while parent invalidates O -> Stale.
    let obs = store
        .put_observed(Some("srv:health".to_owned()), b"pid=1234", vec![])
        .unwrap();

    store.fork("verify-branch").unwrap();
    store.checkout("verify-branch").unwrap();
    let _ = store
        .promote(obs.id(), receipt_for(obs.hash(), "http_health"))
        .unwrap();

    store.checkout("main").unwrap();
    let _ = store.invalidate(obs.id()).unwrap();

    // Merge must refuse to overwrite main's Stale cell with the branch's outdated Verified cell.
    let err = store.merge("verify-branch").unwrap_err();
    assert!(matches!(err, StoreError::MergeGateFailed { .. }));
    let main_obs = store.peek(obs.id()).unwrap();
    assert_eq!(main_obs.provenance(), Provenance::Stale);
    assert!(main_obs.receipt().is_none());

    // After a valid merge, base_snapshot advances so re-merging is a clean no-op.
    store.fork("clean-branch").unwrap();
    store.checkout("clean-branch").unwrap();
    let c = store.put(Some("k:ok".to_owned()), b"good").unwrap();
    let _ = store
        .promote(c.id(), receipt_for(c.hash(), "cargo_test"))
        .unwrap();

    store.checkout("main").unwrap();
    let first = store.merge("clean-branch").unwrap();
    assert_eq!(first.merged_cells, vec![c.id()]);

    let second = store.merge("clean-branch").unwrap();
    assert!(second.merged_cells.is_empty());
}

#[test]
fn merge_with_targets_enforces_non_empty_targets_and_unverified_inferred_gate() {
    let dir = TempDir::new().unwrap();
    let mut store = BasisStore::open(dir.path()).unwrap();

    let pre_fork = store.put(Some("pre".to_owned()), b"base").unwrap();
    let pre_fork = store
        .promote(pre_fork.id(), receipt_for(pre_fork.hash(), "cargo_test"))
        .unwrap();

    store.fork("mixed-branch").unwrap();
    store.checkout("mixed-branch").unwrap();

    let verified_target = store.put(Some("target".to_owned()), b"verified").unwrap();
    let verified_target = store
        .promote(
            verified_target.id(),
            receipt_for(verified_target.hash(), "cargo_test"),
        )
        .unwrap();
    let unverified_sibling = store.put(Some("junk".to_owned()), b"unverified").unwrap();

    store.checkout("main").unwrap();

    // Empty targets slice must be rejected.
    assert!(matches!(
        store.merge_with_targets("mixed-branch", &[]),
        Err(StoreError::MergeGateFailed { .. })
    ));

    // Passing a pre-fork Verified cell cannot smuggle unverified_sibling into main.
    assert!(matches!(
        store.merge_with_targets("mixed-branch", &[pre_fork.id()]),
        Err(StoreError::MergeGateFailed { .. })
    ));

    // Passing verified_target still rejects while unverified_sibling exists on the branch.
    assert!(matches!(
        store.merge_with_targets("mixed-branch", &[verified_target.id()]),
        Err(StoreError::MergeGateFailed { .. })
    ));
    assert!(store.peek(unverified_sibling.id()).is_none());

    // Once unverified_sibling is promoted too, merge_with_targets succeeds.
    store.checkout("mixed-branch").unwrap();
    let _ = store
        .promote(
            unverified_sibling.id(),
            receipt_for(unverified_sibling.hash(), "cargo_test"),
        )
        .unwrap();
    store.checkout("main").unwrap();
    let report = store
        .merge_with_targets("mixed-branch", &[verified_target.id()])
        .unwrap();
    assert_eq!(report.merged_cells.len(), 2);
}

#[test]
fn identical_put_does_not_downgrade_existing_verified_cell() {
    let dir = TempDir::new().unwrap();
    let mut store = BasisStore::open(dir.path()).unwrap();

    let root = store
        .put_observed(Some("src:a".to_owned()), b"source", vec![])
        .unwrap();

    store.reset_read_set();
    let _ = store.get(root.id()).unwrap();
    let inferred = store
        .put(Some("decision:a".to_owned()), b"use sse")
        .unwrap();
    let receipt = receipt_for(inferred.hash(), "policy_check");
    let verified = store.promote(inferred.id(), receipt.clone()).unwrap();

    // Re-emitting the exact same put() with the exact same read set preserves Verified + Receipt.
    store.reset_read_set();
    let _ = store.get(root.id()).unwrap();
    let re_put = store
        .put(Some("decision:a".to_owned()), b"use sse")
        .unwrap();

    assert_eq!(re_put.id(), verified.id());
    assert_eq!(re_put.provenance(), Provenance::Verified);
    assert_eq!(re_put.receipt(), Some(&receipt));
    assert_eq!(store.peek(verified.id()).unwrap().receipt(), Some(&receipt));
}

#[test]
fn large_payload_is_not_duplicated_into_metadata_db_and_remains_searchable() {
    let dir = TempDir::new().unwrap();
    let mut store = BasisStore::open(dir.path()).unwrap();

    let mut large_log = vec![b'x'; 256 * 1024];
    large_log.extend_from_slice(b"\nUNIQUE_NEEDLE_MARKER\n");

    let cell = store
        .put_observed(Some("log:test".to_owned()), &large_log, vec![])
        .unwrap();
    let _ = store
        .promote(cell.id(), receipt_for(cell.hash(), "log_check"))
        .unwrap();

    let hits = store
        .query(&QueryFilter::text_contains("unique_needle_marker"))
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id(), cell.id());

    drop(store);

    // meta.redb must not contain the payload bytes (only compact headers/snapshots).
    let db_bytes = fs::read(dir.path().join("meta.redb")).unwrap();
    let needle_upper = b"UNIQUE_NEEDLE_MARKER";
    let needle_lower = b"unique_needle_marker";
    assert!(
        !db_bytes.windows(needle_upper.len()).any(|w| w == needle_upper),
        "meta.redb must not store raw payload bytes"
    );
    assert!(
        !db_bytes.windows(needle_lower.len()).any(|w| w == needle_lower),
        "meta.redb must not store lowercased payload copies"
    );
}

#[test]
fn merge_succeeds_when_branch_invalidates_inherited_cell_and_produces_fresh_verified_target() {
    let dir = TempDir::new().unwrap();
    let mut store = BasisStore::open(dir.path()).unwrap();

    // Main has an observed file and a verified analysis depending on it.
    let file = store
        .put_observed(Some("file:lib.rs".to_owned()), b"v1", vec![])
        .unwrap();
    store.reset_read_set();
    let _ = store.get(file.id()).unwrap();
    let old_analysis = store
        .put(Some("analysis:v1".to_owned()), b"based on v1")
        .unwrap();
    let old_analysis = store
        .promote(
            old_analysis.id(),
            receipt_for(old_analysis.hash(), "cargo_test"),
        )
        .unwrap();

    // Fork a feature branch to edit the file.
    store.fork("edit-file").unwrap();

    // Main independently adds a post-fork verified cell depending on old_analysis.
    store.reset_read_set();
    let _ = store.get(old_analysis.id()).unwrap();
    let parent_dependent = store
        .put(Some("report:v1".to_owned()), b"summary of v1")
        .unwrap();
    let parent_dependent = store
        .promote(
            parent_dependent.id(),
            receipt_for(parent_dependent.hash(), "report_check"),
        )
        .unwrap();

    // Branch updates file -> cascades Stale to inherited old_analysis, then writes + verifies new_analysis.
    store.checkout("edit-file").unwrap();
    let (updated_file, stale_deps) = store.update_observed(file.id(), b"v2").unwrap();
    assert_eq!(stale_deps, vec![old_analysis.id()]);
    assert_eq!(
        store.peek(old_analysis.id()).unwrap().provenance(),
        Provenance::Stale
    );

    store.reset_read_set();
    let _ = store.get(updated_file.id()).unwrap();
    let new_analysis = store
        .put(Some("analysis:v2".to_owned()), b"based on v2")
        .unwrap();
    let new_analysis = store
        .promote(
            new_analysis.id(),
            receipt_for(new_analysis.hash(), "cargo_test"),
        )
        .unwrap();

    // Merging back into main must succeed: new_analysis lands Verified, and
    // both old_analysis and main's post-fork parent_dependent become Stale with receipts stripped.
    store.checkout("main").unwrap();
    let report = store.merge("edit-file").unwrap();
    assert!(report.merged_cells.contains(&new_analysis.id()));
    assert!(report.invalidated_parent_cells.contains(&parent_dependent.id()));

    assert_eq!(
        store.peek(new_analysis.id()).unwrap().provenance(),
        Provenance::Verified
    );
    assert_eq!(
        store.read_blob(store.peek(file.id()).unwrap().payload_ref()).unwrap(),
        b"v2"
    );

    let main_old = store.peek(old_analysis.id()).unwrap();
    assert_eq!(main_old.provenance(), Provenance::Stale);
    assert!(main_old.receipt().is_none());

    let main_dep = store.peek(parent_dependent.id()).unwrap();
    assert_eq!(main_dep.provenance(), Provenance::Stale);
    assert!(main_dep.receipt().is_none());
}
