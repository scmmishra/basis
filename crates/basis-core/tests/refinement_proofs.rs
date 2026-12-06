use std::collections::BTreeSet;

use basis_core::{
    BlobHash, Budget, BudgetLimits, BudgetSpend, CapabilitySet, Cell, CoreError, Hash, Provenance,
    Receipt, Timeline,
};

/// Deterministic SplitMix64 PRNG (zero external dependencies, reproducible across platforms).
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

    fn range_u64(&mut self, max_inclusive: u64) -> u64 {
        if max_inclusive == u64::MAX {
            self.next_u64()
        } else {
            self.next_u64() % (max_inclusive + 1)
        }
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.usize(items.len())]
    }
}

/// Independent reference matcher for concrete paths against a normalized POSIX glob.
///
/// Used as an external oracle to prove soundness of `CapabilitySet::attenuate`:
///   `attenuate({parent}, {child}).is_ok() && concrete_glob_matches(child, path)`
///   `  ==> concrete_glob_matches(parent, path)`
fn concrete_glob_matches(glob: &str, path: &str) -> bool {
    let g_abs = glob.starts_with('/');
    let p_abs = path.starts_with('/');
    if g_abs != p_abs {
        return false;
    }

    let g_segs: Vec<&str> = normalize_segments(glob, g_abs);
    let p_segs: Vec<&str> = normalize_segments(path, p_abs);

    let m = g_segs.len();
    let n = p_segs.len();
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[m][n] = true;
    for i in (0..m).rev() {
        if g_segs[i] == "**" {
            dp[i][n] = dp[i + 1][n];
        }
    }
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i][j] = if g_segs[i] == "**" {
                dp[i + 1][j] || dp[i][j + 1]
            } else {
                concrete_seg_matches(g_segs[i], p_segs[j]) && dp[i + 1][j + 1]
            };
        }
    }
    dp[0][0]
}

fn normalize_segments(raw: &str, is_abs: bool) -> Vec<&str> {
    let trimmed = if is_abs {
        raw.strip_prefix('/').unwrap_or(raw)
    } else {
        raw
    };
    if is_abs && trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut saw_dot = false;
    for part in trimmed.split('/') {
        if part == "." {
            saw_dot = true;
            continue;
        }
        out.push(part);
    }
    if out.is_empty() && !is_abs && saw_dot {
        out.push(".");
    }
    out
}

fn concrete_seg_matches(pat: &str, seg: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let s: Vec<char> = seg.chars().collect();
    let m = p.len();
    let n = s.len();
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[m][n] = true;
    for i in (0..m).rev() {
        if p[i] == '*' {
            dp[i][n] = dp[i + 1][n];
        }
    }
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i][j] = match p[i] {
                '*' => dp[i + 1][j] || dp[i][j + 1],
                '?' => dp[i + 1][j + 1],
                ch => s[j] == ch && dp[i + 1][j + 1],
            };
        }
    }
    dp[0][0]
}

fn gen_glob(rng: &mut Rng) -> String {
    let seg_pool = [
        "src", "tests", "a", "b", "lib.rs", "main.rs", "*.rs", "a?c", "a*c", "*", "**", "??",
        "*?", "foo*", ".",
    ];
    let is_abs = rng.usize(3) == 0;
    let len = 1 + rng.usize(4);
    let mut parts = Vec::with_capacity(len);
    for _ in 0..len {
        parts.push(*rng.pick(&seg_pool));
    }
    if is_abs {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

fn gen_concrete_path(rng: &mut Rng) -> String {
    let seg_pool = [
        "src", "tests", "a", "b", "x", "ab", "abc", "axc", "axxc", "lib.rs", "main.rs", "foo",
        "foobar", ".",
    ];
    let is_abs = rng.usize(3) == 0;
    let len = 1 + rng.usize(5);
    let mut parts = Vec::with_capacity(len);
    for _ in 0..len {
        parts.push(*rng.pick(&seg_pool));
    }
    if is_abs {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

fn single_glob_caps(glob: &str) -> CapabilitySet {
    let mut fs_globs = BTreeSet::new();
    fs_globs.insert(glob.to_owned());
    CapabilitySet {
        fs_globs,
        ..CapabilitySet::empty()
    }
}

#[test]
fn glob_attenuation_soundness_refinement_proof() {
    let mut rng = Rng::new(0xBA51_5000_0001);

    let globs: Vec<String> = (0..180).map(|_| gen_glob(&mut rng)).collect();
    let paths: Vec<String> = (0..250).map(|_| gen_concrete_path(&mut rng)).collect();

    let mut checked_inclusions = 0usize;
    let mut checked_witnesses = 0usize;

    for p in &globs {
        let p_caps = single_glob_caps(p);
        for c in &globs {
            let c_caps = single_glob_caps(c);
            if p_caps.attenuate(&c_caps).is_ok() {
                checked_inclusions += 1;
                for path in &paths {
                    if concrete_glob_matches(c, path) {
                        checked_witnesses += 1;
                        assert!(
                            concrete_glob_matches(p, path),
                            "SOUNDNESS VIOLATION: parent glob '{p}' accepted child glob '{c}', \
                             but concrete path '{path}' matches child and NOT parent!"
                        );
                    }
                }
            }
        }
    }

    assert!(checked_inclusions > 500, "too few inclusions tested: {checked_inclusions}");
    assert!(checked_witnesses > 5_000, "too few witness paths tested: {checked_witnesses}");
}

fn gen_caps(rng: &mut Rng) -> CapabilitySet {
    let globs = ["**", "src/**", "src/*", "src/core/**", "src/core/lib.rs", "tests/*.rs"];
    let verbs = ["*", "read_file", "write_file", "github.*", "github.read", "github.issues.*"];
    let oracles = ["*", "cargo_test", "clippy", "ci.*", "ci.unit"];
    let hosts = [
        "*",
        "*.github.com",
        "api.github.com",
        "api.github.com:443",
        "*.sub.github.com",
        "localhost:3000",
        "localhost",
    ];

    let mut pick_subset = |pool: &[&str]| -> BTreeSet<String> {
        let count = rng.usize(4);
        let mut out = BTreeSet::new();
        for _ in 0..count {
            out.insert((*rng.pick(pool)).to_owned());
        }
        out
    };

    CapabilitySet {
        fs_globs: pick_subset(&globs),
        act_verbs: pick_subset(&verbs),
        oracles: pick_subset(&oracles),
        network_hosts: pick_subset(&hosts),
        max_fork_depth: rng.usize(5) as u32,
    }
}

#[test]
fn capability_attenuation_forms_reflexive_transitive_partial_order() {
    let mut rng = Rng::new(0xBA51_5000_0002);
    let samples: Vec<CapabilitySet> = (0..60).map(|_| gen_caps(&mut rng)).collect();

    // Reflexivity: every valid CapabilitySet attenuates to itself.
    for a in &samples {
        assert_eq!(a.attenuate(a).unwrap(), *a);
    }

    // Transitivity: (a >= b) && (b >= c) ==> (a >= c).
    let mut transitive_triples = 0usize;
    for a in &samples {
        for b in &samples {
            if a.attenuate(b).is_ok() {
                for c in &samples {
                    if b.attenuate(c).is_ok() {
                        transitive_triples += 1;
                        assert!(
                            a.attenuate(c).is_ok(),
                            "TRANSITIVITY VIOLATION:\n  a={a:?}\n  b={b:?}\n  c={c:?}"
                        );
                    }
                }
            }
        }
    }

    assert!(
        transitive_triples > 200,
        "expected nontrivial transitive sample count, got {transitive_triples}"
    );
}

#[test]
fn budget_attenuation_refinement_and_spend_bounds() {
    let mut rng = Rng::new(0xBA51_5000_0003);

    for _ in 0..500 {
        let parent_limits = BudgetLimits {
            max_tokens: rng.range_u64(50_000),
            max_usd_cents: rng.range_u64(1_000),
            max_wall_secs: rng.range_u64(3_600),
            max_turns: rng.range_u64(100),
        };
        let mut parent = Budget::new(parent_limits);

        let initial_spend = BudgetSpend {
            tokens: rng.range_u64(parent_limits.max_tokens),
            usd_cents: rng.range_u64(parent_limits.max_usd_cents),
            wall_secs: rng.range_u64(parent_limits.max_wall_secs),
            turns: rng.range_u64(parent_limits.max_turns),
        };
        parent.record_spend(initial_spend).unwrap();

        let rem = parent.remaining();
        let child_req = BudgetLimits {
            max_tokens: rng.range_u64(rem.max_tokens),
            max_usd_cents: rng.range_u64(rem.max_usd_cents),
            max_wall_secs: rng.range_u64(rem.max_wall_secs),
            max_turns: rng.range_u64(rem.max_turns),
        };

        let mut child = parent.sub_budget(child_req).unwrap();
        assert!(child.max_tokens() <= rem.max_tokens);
        assert!(child.max_usd_cents() <= rem.max_usd_cents);
        assert!(child.max_wall_secs() <= rem.max_wall_secs);
        assert!(child.max_turns() <= rem.max_turns);

        // Any valid spend within child never exceeds parent's remaining budget.
        let child_spend = BudgetSpend {
            tokens: rng.range_u64(child.max_tokens()),
            usd_cents: rng.range_u64(child.max_usd_cents()),
            wall_secs: rng.range_u64(child.max_wall_secs()),
            turns: rng.range_u64(child.max_turns()),
        };
        child.record_spend(child_spend).unwrap();
        assert!(child.spent_tokens() <= rem.max_tokens);
        assert!(child.spent_usd_cents() <= rem.max_usd_cents);
        assert!(child.spent_wall_secs() <= rem.max_wall_secs);
        assert!(child.spent_turns() <= rem.max_turns);

        // Requesting +1 on tokens above parent remaining must always fail.
        if rem.max_tokens < u64::MAX {
            let over = BudgetLimits {
                max_tokens: rem.max_tokens + 1,
                ..rem
            };
            assert!(matches!(
                parent.sub_budget(over),
                Err(CoreError::BudgetAttenuationExceeded { .. })
            ));
        }
    }
}

#[test]
fn cell_and_timeline_illegal_states_are_unrepresentable() {
    let payload = BlobHash::of_bytes(b"state-machine-proof");

    // Exhaustively check every initial Provenance state.
    for prov in [
        Provenance::Inferred,
        Provenance::Observed,
        Provenance::Asserted,
        Provenance::Verified,
        Provenance::Stale,
    ] {
        let res = Cell::new(Some("k".to_owned()), payload, prov, vec![]);
        if prov == Provenance::Verified {
            assert_eq!(res, Err(CoreError::UnverifiedPromotion));
            continue;
        }
        let cell = res.unwrap();
        assert!(cell.validate().is_ok());
        assert_eq!(cell.provenance(), prov);
        assert!(cell.receipt().is_none());

        let valid_receipt = Receipt {
            oracle: "oracle".to_owned(),
            oracle_hash: Hash::of(b"oracle-def"),
            input_hash: cell.hash(),
            timestamp: 1,
            output_summary: "ok".to_owned(),
        };

        let promo = cell.promoted(valid_receipt);
        match prov {
            Provenance::Inferred | Provenance::Observed => {
                let verified = promo.unwrap();
                assert_eq!(verified.provenance(), Provenance::Verified);
                assert!(verified.receipt().is_some());
                assert!(verified.validate().is_ok());

                let stale = verified.invalidated();
                assert_eq!(stale.provenance(), Provenance::Stale);
                assert!(stale.receipt().is_none());
                assert!(stale.validate().is_ok());
            }
            Provenance::Asserted | Provenance::Stale | Provenance::Verified => {
                assert!(matches!(promo, Err(CoreError::InvalidPromotion { .. })));
            }
        }
    }

    // Timeline deserialization must reject illegal states: empty name, self-parent, invalid glob, junk IPv6.
    let self_parent_json = serde_json::json!({
        "name": "main",
        "parent": "main",
        "capabilities": CapabilitySet::empty(),
        "budget": Budget::new(BudgetLimits::default())
    });
    assert!(serde_json::from_value::<Timeline>(self_parent_json).is_err());

    let empty_name_json = serde_json::json!({
        "name": "   ",
        "parent": null,
        "capabilities": CapabilitySet::empty(),
        "budget": Budget::new(BudgetLimits::default())
    });
    assert!(serde_json::from_value::<Timeline>(empty_name_json).is_err());

    let bad_glob_caps = CapabilitySet {
        fs_globs: ["src/../etc/passwd".to_owned()].into_iter().collect(),
        ..CapabilitySet::empty()
    };
    let bad_caps_json = serde_json::json!({
        "name": "main",
        "parent": null,
        "capabilities": bad_glob_caps,
        "budget": Budget::new(BudgetLimits::default())
    });
    assert!(serde_json::from_value::<Timeline>(bad_caps_json).is_err());

    let junk_host_caps = CapabilitySet {
        network_hosts: ["foo:bar:baz".to_owned()].into_iter().collect(),
        ..CapabilitySet::empty()
    };
    assert!(junk_host_caps.validate().is_err());
}
