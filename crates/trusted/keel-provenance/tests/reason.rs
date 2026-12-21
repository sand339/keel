//! Reason tiers (PLAN D110).

use keel_provenance::reason::{REASONS, Tier, tier};
use std::{collections::BTreeSet, fs, path::Path};

#[test]
fn tiers() {
    assert_eq!(tier("intent:egress-host"), Tier::Standing);
    assert_eq!(tier("kernel:minimum-rank"), Tier::Derived);
    assert_eq!(tier("payload:flow"), Tier::PromptOnly);
    assert_eq!(tier("deny:payload-secret"), Tier::Never);
    assert_eq!(tier("deny:policy:no-pushes"), Tier::Never);
    assert_eq!(tier("policy:review-writes"), Tier::PromptOnly);
    assert_eq!(tier("something-new"), Tier::PromptOnly);
    assert_eq!(tier("kernel:model-budget"), Tier::Never);
}

#[test]
fn every_reason_is_named_once() {
    let mut names = BTreeSet::new();
    for (name, _) in REASONS {
        assert!(names.insert(*name), "{name} is listed twice");
        assert!(
            !name.starts_with("deny:"),
            "{name}: deny: reasons need no row"
        );
    }
}

/// The quoted names that follow `pattern` in `text`.
fn quoted_after<'a>(text: &'a str, pattern: &str) -> Vec<&'a str> {
    text.match_indices(pattern)
        .filter_map(|(at, _)| {
            let rest = text[at + pattern.len()..].trim_start();
            let rest = rest.strip_prefix('"')?;
            rest.split('"').next()
        })
        .collect()
}

#[test]
fn the_trusted_code_names_no_reason_missing_from_the_table() {
    let trusted = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let kernel = fs::read_to_string(trusted.join("keel-kernel/src/lib.rs")).unwrap();
    let cedar =
        fs::read_to_string(trusted.join("keel-policy/policy/default/policies.cedar")).unwrap();
    let mut named: Vec<&str> = quoted_after(&kernel, "Violation::new(");
    named.extend(quoted_after(&kernel, "_RULE: &str ="));
    named.extend(quoted_after(&cedar, "@id("));
    assert!(named.len() > 20, "the scan found only {named:?}");
    for name in named {
        assert!(
            name.starts_with("deny:") || REASONS.iter().any(|(listed, _)| *listed == name),
            "{name} has no tier in keel_provenance::reason::REASONS"
        );
    }
}
