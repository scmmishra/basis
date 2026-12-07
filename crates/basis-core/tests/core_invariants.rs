use std::collections::BTreeSet;
use std::str::FromStr;

use basis_core::{
    BlobHash, Budget, BudgetLimits, BudgetResource, BudgetSpend, CapabilityKind, CapabilitySet,
    Cell, CellId, CoreError, Hash, Provenance, Receipt, Timeline,
};

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn sample_receipt(input_hash: Hash) -> Receipt {
    Receipt {
        oracle: "cargo_test".to_owned(),
        oracle_hash: Hash::of(b"oracle-script-v1"),
        input_hash,
        timestamp: 1_700_000_000,
        output_summary: "all 42 tests passed".to_owned(),
    }
}

fn sample_parent_caps() -> CapabilitySet {
    CapabilitySet {
        fs_globs: set(&["src/**", "tests/*.rs", "Cargo.toml"]),
        act_verbs: set(&["read_file", "write_file", "github.*"]),
        oracles: set(&["cargo_test", "clippy", "ci.*"]),
        network_hosts: set(&["api.github.com", "*.example.com", "localhost:3000"]),
        max_fork_depth: 3,
    }
}

fn sample_parent_budget() -> Budget {
    Budget::new(BudgetLimits {
        max_tokens: 100_000,
        max_usd_cents: 500,
        max_wall_secs: 600,
        max_turns: 20,
    })
}

// ---------------------------------------------------------------------------
// Hash, CellId, BlobHash tests
// ---------------------------------------------------------------------------

#[test]
fn hash_blake3_determinism_hex_and_serde() {
    let h1 = Hash::of(b"basis-kernel");
    let h2 = Hash::of(b"basis-kernel");
    let h3 = Hash::of(b"basis-kernel-modified");

    assert_eq!(h1, h2);
    assert_ne!(h1, h3);

    let hex = h1.to_hex();
    assert_eq!(hex.len(), 64);
    assert_eq!(h1.to_string(), hex);
    assert_eq!(Hash::from_hex(&hex).unwrap(), h1);
    assert_eq!(Hash::from_str(&hex).unwrap(), h1);

    let json = serde_json::to_string(&h1).unwrap();
    assert_eq!(json, format!("\"{hex}\""));
    let decoded: Hash = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, h1);

    assert!(matches!(
        Hash::from_hex("not-valid-hex"),
        Err(CoreError::InvalidHexHash(_))
    ));
    assert!(matches!(
        Hash::from_hex("abcd"),
        Err(CoreError::InvalidHexHash(_))
    ));
}

#[test]
fn cell_id_and_blob_hash_roundtrip() {
    let blob = BlobHash::of_bytes(b"fn main() {}");
    let cell_id = CellId::derive(b"cell-seed");

    assert_eq!(blob, BlobHash::from_hash(Hash::of(b"fn main() {}")));
    assert_eq!(cell_id, CellId::from_hash(Hash::of(b"cell-seed")));

    let blob_json = serde_json::to_string(&blob).unwrap();
    let cell_id_json = serde_json::to_string(&cell_id).unwrap();
    assert_eq!(serde_json::from_str::<BlobHash>(&blob_json).unwrap(), blob);
    assert_eq!(
        serde_json::from_str::<CellId>(&cell_id_json).unwrap(),
        cell_id
    );
}

// ---------------------------------------------------------------------------
// Cell determinism, provenance, and receipt revocation tests
// ---------------------------------------------------------------------------

#[test]
fn cell_content_hashing_is_deterministic_and_order_independent_for_deps() {
    let payload = BlobHash::of_bytes(b"decision: use SSE");
    let dep_a = CellId::derive(b"dep-a");
    let dep_b = CellId::derive(b"dep-b");

    let c1 = Cell::new(
        Some("decision:transport".to_owned()),
        payload,
        Provenance::Inferred,
        vec![dep_a, dep_b, dep_a],
    )
    .unwrap();

    let c2 = Cell::new(
        Some("decision:transport".to_owned()),
        payload,
        Provenance::Inferred,
        vec![dep_b, dep_a],
    )
    .unwrap();

    assert_eq!(c1.id(), c2.id());
    assert_eq!(c1.hash(), c2.hash());
    assert_eq!(c1.depends_on(), c2.depends_on());
    assert_eq!(c1.depends_on().len(), 2);
    assert_eq!(c1.hash(), c1.compute_hash());
    assert!(c1.validate().is_ok());

    // Changing any field changes the content hash.
    let diff_key = Cell::with_id(
        c1.id(),
        Some("decision:other".to_owned()),
        payload,
        Provenance::Inferred,
        vec![dep_a, dep_b],
    )
    .unwrap();
    assert_ne!(c1.hash(), diff_key.hash());

    let diff_payload = Cell::with_id(
        c1.id(),
        Some("decision:transport".to_owned()),
        BlobHash::of_bytes(b"decision: use WebSockets"),
        Provenance::Inferred,
        vec![dep_a, dep_b],
    )
    .unwrap();
    assert_ne!(c1.hash(), diff_payload.hash());

    let diff_prov = Cell::with_id(
        c1.id(),
        Some("decision:transport".to_owned()),
        payload,
        Provenance::Asserted,
        vec![dep_a, dep_b],
    )
    .unwrap();
    assert_ne!(c1.hash(), diff_prov.hash());
}

#[test]
fn cell_cannot_be_created_directly_as_verified() {
    let payload = BlobHash::of_bytes(b"claimed truth");
    let res = Cell::new(None, payload, Provenance::Verified, vec![]);
    assert_eq!(res, Err(CoreError::UnverifiedPromotion));

    let res_with_id = Cell::with_id(
        CellId::derive(b"id"),
        None,
        payload,
        Provenance::Verified,
        vec![],
    );
    assert_eq!(res_with_id, Err(CoreError::UnverifiedPromotion));
}

#[test]
fn marking_verified_cell_stale_always_revokes_receipt_and_updates_hash() {
    let payload = BlobHash::of_bytes(b"impl rate limiter");
    let mut cell = Cell::new(
        Some("fix:rate-limiter".to_owned()),
        payload,
        Provenance::Inferred,
        vec![],
    )
    .unwrap();

    let inferred_hash = cell.hash();
    assert_eq!(cell.provenance(), Provenance::Inferred);
    assert!(cell.receipt().is_none());

    // Promote via external oracle receipt.
    let receipt = sample_receipt(inferred_hash);
    cell.promote(receipt.clone()).unwrap();
    assert_eq!(cell.provenance(), Provenance::Verified);
    assert_eq!(cell.receipt(), Some(&receipt));
    let verified_hash = cell.hash();
    assert_ne!(verified_hash, inferred_hash);
    assert_eq!(verified_hash, cell.compute_hash());
    assert!(cell.validate().is_ok());

    // Immutable invalidation also revokes receipt.
    let stale_copy = cell.invalidated();
    assert_eq!(stale_copy.id(), cell.id());
    assert_eq!(stale_copy.provenance(), Provenance::Stale);
    assert!(stale_copy.receipt().is_none());
    assert_ne!(stale_copy.hash(), verified_hash);
    assert!(stale_copy.validate().is_ok());

    // In-place mark_stale revokes and returns the receipt.
    let revoked = cell.mark_stale();
    assert_eq!(revoked, Some(receipt));
    assert_eq!(cell.provenance(), Provenance::Stale);
    assert!(cell.receipt().is_none());
    assert_eq!(cell.hash(), stale_copy.hash());
    assert_eq!(cell.hash(), cell.compute_hash());
    assert!(cell.validate().is_ok());

    // Calling mark_stale again is idempotent and returns None.
    assert_eq!(cell.mark_stale(), None);
    assert_eq!(cell.provenance(), Provenance::Stale);
    assert!(cell.receipt().is_none());
}

#[test]
fn cell_promote_enforces_provenance_and_input_hash_invariants() {
    let payload = BlobHash::of_bytes(b"cell-body");

    // Mismatched input_hash must fail.
    let inferred = Cell::new(None, payload, Provenance::Inferred, vec![]).unwrap();
    let wrong_receipt = sample_receipt(Hash::of(b"different-cell"));
    assert!(matches!(
        inferred.promoted(wrong_receipt),
        Err(CoreError::InvalidPromotion {
            provenance: Provenance::Inferred,
            ..
        })
    ));

    // Observed cells can be promoted with a matching input_hash.
    let observed = Cell::new(None, payload, Provenance::Observed, vec![]).unwrap();
    let verified = observed.promoted(sample_receipt(observed.hash())).unwrap();
    assert_eq!(verified.provenance(), Provenance::Verified);

    // Already-Verified cells cannot be promoted again directly.
    assert!(matches!(
        verified.promoted(sample_receipt(verified.hash())),
        Err(CoreError::InvalidPromotion {
            provenance: Provenance::Verified,
            ..
        })
    ));

    // Stale cells cannot be promoted directly.
    let stale = verified.invalidated();
    assert!(matches!(
        stale.promoted(sample_receipt(stale.hash())),
        Err(CoreError::InvalidPromotion {
            provenance: Provenance::Stale,
            ..
        })
    ));

    // Asserted cells cannot be promoted via oracle.
    let asserted = Cell::new(None, payload, Provenance::Asserted, vec![]).unwrap();
    assert!(matches!(
        asserted.promoted(sample_receipt(asserted.hash())),
        Err(CoreError::InvalidPromotion {
            provenance: Provenance::Asserted,
            ..
        })
    ));
}

#[test]
fn cell_serde_rejects_forged_verified_or_stale_with_receipt() {
    let payload = BlobHash::of_bytes(b"payload");
    let cell = Cell::new(None, payload, Provenance::Inferred, vec![]).unwrap();
    let verified = cell.promoted(sample_receipt(cell.hash())).unwrap();

    // Valid round-trip succeeds.
    let json = serde_json::to_string(&verified).unwrap();
    let roundtrip: Cell = serde_json::from_str(&json).unwrap();
    assert_eq!(roundtrip, verified);

    // Tampered: Verified without receipt must fail deserialization.
    let mut value = serde_json::to_value(&verified).unwrap();
    value["receipt"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<Cell>(value).is_err());

    // Tampered: Stale still carrying a receipt must fail deserialization.
    let mut value = serde_json::to_value(&verified).unwrap();
    value["provenance"] = serde_json::Value::String("Stale".to_owned());
    assert!(serde_json::from_value::<Cell>(value).is_err());

    // Tampered: mismatched hash must fail deserialization.
    let mut value = serde_json::to_value(&verified).unwrap();
    value["hash"] = serde_json::Value::String(Hash::of(b"forged").to_hex());
    assert!(serde_json::from_value::<Cell>(value).is_err());
}

// ---------------------------------------------------------------------------
// CapabilitySet attenuation tests
// ---------------------------------------------------------------------------

#[test]
fn capability_attenuate_allows_strict_narrowing_and_identity() {
    let parent = sample_parent_caps();

    // Reflexive attenuation succeeds.
    assert_eq!(parent.attenuate(&parent).unwrap(), parent);

    // Narrowed child capabilities across every dimension succeed.
    let child_req = CapabilitySet {
        fs_globs: set(&[
            "src/core/**",
            "src/core/lib.rs",
            "./src/cell.rs",
            "tests/core_invariants.rs",
            "Cargo.toml",
        ]),
        act_verbs: set(&["read_file", "github.create_issue", "github.issues.*"]),
        oracles: set(&["cargo_test", "ci.unit"]),
        network_hosts: set(&[
            "api.github.com:443",
            "sub.example.com",
            "*.sub.example.com",
            "localhost:3000",
        ]),
        max_fork_depth: 1,
    };

    let attenuated = parent.attenuate(&child_req).unwrap();
    assert_eq!(attenuated, child_req);

    // Empty capability set is always a valid attenuation.
    let empty = CapabilitySet::empty();
    assert_eq!(parent.attenuate(&empty).unwrap(), empty);
}

#[test]
fn capability_attenuate_rejects_widening_filesystem_globs() {
    let parent = sample_parent_caps();

    let widening_attempts = [
        "**",                      // widen src/** to everything
        "src_other/**",            // prefix boundary confusion
        "tests/**",                // widen single-level * to recursive **
        "tests/*",                 // widen *.rs to *
        "tests/*.toml",            // sibling extension
        "README.md",               // unrelated file
        "Cargo.*",                 // widen literal file to wildcard
        "/etc/passwd",             // absolute path from relative parent
        "src/../Cargo.toml",       // path traversal
        "src/../../etc/passwd",    // path traversal
        "src/core\\lib.rs",        // backslash separator
    ];

    for bad_glob in widening_attempts {
        let req = CapabilitySet {
            fs_globs: set(&[bad_glob]),
            ..CapabilitySet::empty()
        };
        let err = parent.attenuate(&req).unwrap_err();
        assert!(
            matches!(
                err,
                CoreError::CapabilityEscalation {
                    kind: CapabilityKind::FilesystemGlob,
                    ..
                } | CoreError::InvalidCapabilityPattern {
                    kind: CapabilityKind::FilesystemGlob,
                    ..
                }
            ),
            "expected FilesystemGlob rejection for '{bad_glob}', got {err:?}"
        );
    }

    // `?` cannot be widened to `*`.
    let question_parent = CapabilitySet {
        fs_globs: set(&["src/a?c.rs"]),
        ..CapabilitySet::empty()
    };
    let ok_literal = CapabilitySet {
        fs_globs: set(&["src/abc.rs"]),
        ..CapabilitySet::empty()
    };
    assert!(question_parent.attenuate(&ok_literal).is_ok());

    let wider_star = CapabilitySet {
        fs_globs: set(&["src/a*c.rs"]),
        ..CapabilitySet::empty()
    };
    assert!(matches!(
        question_parent.attenuate(&wider_star),
        Err(CoreError::CapabilityEscalation {
            kind: CapabilityKind::FilesystemGlob,
            ..
        })
    ));

    // Relative `**` cannot cover absolute paths.
    let relative_star_parent = CapabilitySet {
        fs_globs: set(&["**"]),
        ..CapabilitySet::empty()
    };
    for bad_glob in ["/**", "/tmp/file.rs"] {
        let req = CapabilitySet {
            fs_globs: set(&[bad_glob]),
            ..CapabilitySet::empty()
        };
        assert!(
            matches!(
                relative_star_parent.attenuate(&req),
                Err(CoreError::CapabilityEscalation {
                    kind: CapabilityKind::FilesystemGlob,
                    ..
                })
            ),
            "expected escalation rejection for '{bad_glob}'"
        );
    }

    // Parent `src/**/*` requires at least one segment under `src`, so `src/**` (which matches `src`) is wider.
    let nested_parent = CapabilitySet {
        fs_globs: set(&["src/**/*"]),
        ..CapabilitySet::empty()
    };
    let wider_req = CapabilitySet {
        fs_globs: set(&["src/**"]),
        ..CapabilitySet::empty()
    };
    assert!(matches!(
        nested_parent.attenuate(&wider_req),
        Err(CoreError::CapabilityEscalation {
            kind: CapabilityKind::FilesystemGlob,
            ..
        })
    ));
}

#[test]
fn capability_attenuate_rejects_adding_or_widening_act_verbs() {
    let parent = sample_parent_caps();

    for bad_verb in ["shell", "spawn_process", "git_push", "*", "github_evil.read", "slack.*"] {
        let req = CapabilitySet {
            act_verbs: set(&[bad_verb]),
            ..CapabilitySet::empty()
        };
        assert!(
            matches!(
                parent.attenuate(&req),
                Err(CoreError::CapabilityEscalation {
                    kind: CapabilityKind::ActVerb,
                    ..
                })
            ),
            "expected ActVerb escalation rejection for '{bad_verb}'"
        );
    }

    // Exact verb cannot be widened to namespace wildcard.
    let narrow_parent = CapabilitySet {
        act_verbs: set(&["github.read"]),
        ..CapabilitySet::empty()
    };
    let wider_req = CapabilitySet {
        act_verbs: set(&["github.*"]),
        ..CapabilitySet::empty()
    };
    assert!(matches!(
        narrow_parent.attenuate(&wider_req),
        Err(CoreError::CapabilityEscalation {
            kind: CapabilityKind::ActVerb,
            ..
        })
    ));
}

#[test]
fn capability_attenuate_rejects_adding_or_widening_oracles() {
    let parent = sample_parent_caps();

    for bad_oracle in ["deploy_prod", "human", "*", "ci_other.run"] {
        let req = CapabilitySet {
            oracles: set(&[bad_oracle]),
            ..CapabilitySet::empty()
        };
        assert!(
            matches!(
                parent.attenuate(&req),
                Err(CoreError::CapabilityEscalation {
                    kind: CapabilityKind::Oracle,
                    ..
                })
            ),
            "expected Oracle escalation rejection for '{bad_oracle}'"
        );
    }
}

#[test]
fn capability_attenuate_rejects_adding_or_widening_network_hosts() {
    let parent = sample_parent_caps();

    for bad_host in [
        "evil.com",
        "*.github.com",       // widening exact api.github.com
        "*",                  // widening to all hosts
        "example.com",        // apex domain is NOT covered by *.example.com
        "evilexample.com",    // missing dot boundary
        "*.com",              // wider wildcard than *.example.com
        "localhost",          // removing port restriction from localhost:3000
        "localhost:8080",     // different port than localhost:3000
    ] {
        let req = CapabilitySet {
            network_hosts: set(&[bad_host]),
            ..CapabilitySet::empty()
        };
        assert!(
            matches!(
                parent.attenuate(&req),
                Err(CoreError::CapabilityEscalation {
                    kind: CapabilityKind::NetworkHost,
                    ..
                })
            ),
            "expected NetworkHost escalation rejection for '{bad_host}'"
        );
    }
}

#[test]
fn capability_attenuate_rejects_increasing_max_fork_depth() {
    let parent = sample_parent_caps();
    let req = CapabilitySet {
        max_fork_depth: parent.max_fork_depth + 1,
        ..CapabilitySet::empty()
    };
    assert!(matches!(
        parent.attenuate(&req),
        Err(CoreError::CapabilityEscalation {
            kind: CapabilityKind::MaxForkDepth,
            ..
        })
    ));
}

// ---------------------------------------------------------------------------
// Budget attenuation & limit tracking tests
// ---------------------------------------------------------------------------

#[test]
fn budget_tracks_spend_and_checks_limits() {
    let mut budget = sample_parent_budget();
    assert!(budget.check_limit().is_ok());
    assert!(!budget.is_exhausted());

    budget
        .record_spend(BudgetSpend {
            tokens: 40_000,
            usd_cents: 200,
            wall_secs: 120,
            turns: 5,
        })
        .unwrap();

    assert_eq!(budget.remaining_tokens(), 60_000);
    assert_eq!(budget.remaining_usd_cents(), 300);
    assert_eq!(budget.remaining_wall_secs(), 480);
    assert_eq!(budget.remaining_turns(), 15);
    assert!(budget.check_limit().is_ok());

    // Spending exactly up to a limit is allowed (not exceeded), though exhausted.
    budget
        .record_spend(BudgetSpend {
            tokens: 60_000,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(budget.remaining_tokens(), 0);
    assert!(budget.is_exhausted());
    assert!(budget.check_limit().is_ok());

    // Exceeding by 1 token triggers BudgetExceeded.
    let err = budget
        .record_spend(BudgetSpend {
            tokens: 1,
            ..Default::default()
        })
        .unwrap_err();
    assert_eq!(
        err,
        CoreError::BudgetExceeded {
            resource: BudgetResource::Tokens,
            spent: 100_001,
            limit: 100_000,
        }
    );
}

#[test]
fn budget_sub_budget_enforces_remaining_allowance_across_all_dimensions() {
    let mut parent = sample_parent_budget();
    parent
        .record_spend(BudgetSpend {
            tokens: 70_000,
            usd_cents: 350,
            wall_secs: 400,
            turns: 14,
        })
        .unwrap();

    // Remaining: tokens=30_000, usd_cents=150, wall_secs=200, turns=6
    let valid_req = BudgetLimits {
        max_tokens: 30_000,
        max_usd_cents: 150,
        max_wall_secs: 200,
        max_turns: 6,
    };
    let child = parent.sub_budget(valid_req).unwrap();
    assert_eq!(child.limits(), valid_req);
    assert_eq!(child.spent_tokens(), 0);
    assert_eq!(child.spent_usd_cents(), 0);
    assert_eq!(child.spent_wall_secs(), 0);
    assert_eq!(child.spent_turns(), 0);

    // Exceeding tokens
    let err = parent
        .sub_budget(BudgetLimits {
            max_tokens: 30_001,
            ..valid_req
        })
        .unwrap_err();
    assert_eq!(
        err,
        CoreError::BudgetAttenuationExceeded {
            resource: BudgetResource::Tokens,
            requested: 30_001,
            remaining: 30_000,
        }
    );

    // Exceeding usd_cents
    let err = parent
        .sub_budget(BudgetLimits {
            max_usd_cents: 151,
            ..valid_req
        })
        .unwrap_err();
    assert_eq!(
        err,
        CoreError::BudgetAttenuationExceeded {
            resource: BudgetResource::UsdCents,
            requested: 151,
            remaining: 150,
        }
    );

    // Exceeding wall_secs
    let err = parent
        .sub_budget(BudgetLimits {
            max_wall_secs: 201,
            ..valid_req
        })
        .unwrap_err();
    assert_eq!(
        err,
        CoreError::BudgetAttenuationExceeded {
            resource: BudgetResource::WallSecs,
            requested: 201,
            remaining: 200,
        }
    );

    // Exceeding turns
    let err = parent
        .sub_budget(BudgetLimits {
            max_turns: 7,
            ..valid_req
        })
        .unwrap_err();
    assert_eq!(
        err,
        CoreError::BudgetAttenuationExceeded {
            resource: BudgetResource::Turns,
            requested: 7,
            remaining: 6,
        }
    );

    // If parent itself exceeds its budget, even a zero sub-budget is rejected.
    let _ = parent.record_spend(BudgetSpend {
        turns: 7,
        ..Default::default()
    });
    assert!(matches!(
        parent.sub_budget(BudgetLimits::default()),
        Err(CoreError::BudgetExceeded {
            resource: BudgetResource::Turns,
            ..
        })
    ));
}

// ---------------------------------------------------------------------------
// Timeline tests
// ---------------------------------------------------------------------------

#[test]
fn timeline_spawn_enforces_lineage_attenuation_and_fork_depth() {
    let root_caps = CapabilitySet {
        max_fork_depth: 1,
        ..sample_parent_caps()
    };
    let root = Timeline::root("main", root_caps, sample_parent_budget()).unwrap();
    assert_eq!(root.name(), "main");
    assert_eq!(root.parent(), None);

    // Child cannot retain the same max_fork_depth as parent (spawning consumes 1 level).
    let same_depth_caps = CapabilitySet {
        fs_globs: set(&["src/**"]),
        act_verbs: set(&["read_file"]),
        oracles: set(&["cargo_test"]),
        network_hosts: set(&[]),
        max_fork_depth: 1,
    };
    assert!(matches!(
        root.spawn_child("worker-bad-depth", &same_depth_caps, root.budget().limits()),
        Err(CoreError::CapabilityEscalation {
            kind: CapabilityKind::MaxForkDepth,
            ..
        })
    ));

    // Valid child with max_fork_depth = 0 and attenuated caps/budget.
    let child_caps = CapabilitySet {
        fs_globs: set(&["src/core/**"]),
        act_verbs: set(&["read_file"]),
        oracles: set(&["cargo_test"]),
        network_hosts: set(&[]),
        max_fork_depth: 0,
    };
    let child_budget = BudgetLimits {
        max_tokens: 10_000,
        max_usd_cents: 50,
        max_wall_secs: 60,
        max_turns: 5,
    };

    let child = root
        .spawn_child("worker-1", &child_caps, child_budget)
        .unwrap();
    assert_eq!(child.name(), "worker-1");
    assert_eq!(child.parent(), Some("main"));
    assert_eq!(child.capabilities(), &child_caps);
    assert_eq!(child.budget().limits(), child_budget);

    // Child at max_fork_depth = 0 cannot spawn a grandchild.
    assert!(matches!(
        child.spawn_child("grandchild", &CapabilitySet::empty(), BudgetLimits::default()),
        Err(CoreError::MaxForkDepthExceeded { .. })
    ));

    // Serde round-trip of Timeline.
    let json = serde_json::to_string(&child).unwrap();
    let decoded: Timeline = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, child);
}

// ---------------------------------------------------------------------------
// Standalone POSIX glob helper tests
// ---------------------------------------------------------------------------

#[test]
fn glob_matches_supports_star_globstar_and_rejects_invalid_patterns() {
    basis_core::validate_glob("astro.config.*").unwrap();
    basis_core::validate_glob("node_modules/astro/**").unwrap();
    basis_core::validate_glob("package.json").unwrap();

    assert!(basis_core::glob_matches("astro.config.*", "astro.config.mjs").unwrap());
    assert!(basis_core::glob_matches("astro.config.*", "astro.config.ts").unwrap());
    assert!(!basis_core::glob_matches("astro.config.*", "src/astro.config.mjs").unwrap());

    assert!(
        basis_core::glob_matches("node_modules/astro/**", "node_modules/astro/package.json")
            .unwrap()
    );
    assert!(
        basis_core::glob_matches(
            "node_modules/astro/**",
            "node_modules/astro/dist/core/index.js"
        )
        .unwrap()
    );
    assert!(
        !basis_core::glob_matches("node_modules/astro/**", "node_modules/react/package.json")
            .unwrap()
    );

    assert!(basis_core::glob_matches("package.json", "package.json").unwrap());
    assert!(basis_core::glob_matches("package.json", "./package.json").unwrap());
    assert!(!basis_core::glob_matches("package.json", "sub/package.json").unwrap());

    assert!(matches!(
        basis_core::validate_glob("../etc/passwd"),
        Err(CoreError::InvalidCapabilityPattern {
            kind: CapabilityKind::FilesystemGlob,
            ..
        })
    ));
    assert!(matches!(
        basis_core::glob_matches("../etc/passwd", "etc/passwd"),
        Err(CoreError::InvalidCapabilityPattern {
            kind: CapabilityKind::FilesystemGlob,
            ..
        })
    ));
    assert!(matches!(
        basis_core::glob_matches("src\\main.rs", "src/main.rs"),
        Err(CoreError::InvalidCapabilityPattern {
            kind: CapabilityKind::FilesystemGlob,
            ..
        })
    ));
}

#[test]
fn network_host_matching_supports_exact_wildcards_ports_and_rejects_invalid() {
    assert!(basis_core::validate_host_pattern("registry.npmjs.org").is_ok());
    assert!(basis_core::validate_host_pattern("*.github.com").is_ok());
    assert!(basis_core::validate_host_pattern("localhost:8080").is_ok());
    assert!(basis_core::validate_host_pattern("*").is_ok());

    // Exact host matches any valid port, case-insensitively.
    assert!(basis_core::host_pattern_matches("registry.npmjs.org", "registry.npmjs.org", 443).unwrap());
    assert!(basis_core::host_pattern_matches("registry.npmjs.org", "REGISTRY.NPMJS.ORG", 80).unwrap());
    assert!(!basis_core::host_pattern_matches("registry.npmjs.org", "evil.registry.npmjs.org", 443).unwrap());

    // Wildcard host matches subdomains, never apex or missing dot boundary.
    assert!(basis_core::host_pattern_matches("*.github.com", "api.github.com", 443).unwrap());
    assert!(basis_core::host_pattern_matches("*.github.com", "a.b.github.com", 443).unwrap());
    assert!(!basis_core::host_pattern_matches("*.github.com", "github.com", 443).unwrap());
    assert!(!basis_core::host_pattern_matches("*.github.com", "evilgithub.com", 443).unwrap());
    assert!(!basis_core::host_pattern_matches("*.github.com", "raw.githubusercontent.com", 443).unwrap());

    // Port-pinned pattern enforces exact port.
    assert!(basis_core::host_pattern_matches("localhost:8080", "localhost", 8080).unwrap());
    assert!(!basis_core::host_pattern_matches("localhost:8080", "localhost", 8081).unwrap());
    assert!(!basis_core::host_pattern_matches("localhost:8080", "localhost", 0).unwrap());

    // Pattern-to-pattern coverage (used for capability attenuation checks).
    assert!(basis_core::host_pattern_covers("*.github.com", "api.github.com").unwrap());
    assert!(!basis_core::host_pattern_covers("*.github.com", "github.com").unwrap());
    assert!(basis_core::host_pattern_covers("*", "localhost:8080").unwrap());
    assert!(!basis_core::host_pattern_covers("localhost:8080", "localhost").unwrap());

    // CapabilitySet::allows_network_host and covers_network_host_pattern.
    let caps = CapabilitySet {
        network_hosts: set(&["registry.npmjs.org", "*.github.com", "localhost:8080"]),
        ..CapabilitySet::empty()
    };
    assert!(caps.allows_network_host("registry.npmjs.org", 443));
    assert!(caps.allows_network_host("api.github.com", 443));
    assert!(caps.allows_network_host("localhost", 8080));
    assert!(!caps.allows_network_host("localhost", 8081));
    assert!(!caps.allows_network_host("evil.example.com", 443));
    assert!(caps.covers_network_host_pattern("api.github.com"));
    assert!(!caps.covers_network_host_pattern("evil.example.com"));

    // Invalid patterns return Err(CoreError::InvalidCapabilityPattern).
    for bad in ["http://foo", "a/b", "user@host", "", "foo:0", "foo:notaport", "*github.com"] {
        assert!(
            matches!(
                basis_core::validate_host_pattern(bad),
                Err(CoreError::InvalidCapabilityPattern {
                    kind: CapabilityKind::NetworkHost,
                    ..
                })
            ),
            "expected InvalidCapabilityPattern for '{bad}'"
        );
        assert!(
            matches!(
                basis_core::host_pattern_matches(bad, "foo", 80),
                Err(CoreError::InvalidCapabilityPattern {
                    kind: CapabilityKind::NetworkHost,
                    ..
                })
            ),
            "expected InvalidCapabilityPattern from host_pattern_matches for '{bad}'"
        );
    }
}
