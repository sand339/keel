//! An accepted policy outlives the schema it was accepted under
//! (PLAN D119).

use super::{Action, POLICIES, SCHEMA, StatefulPolicy};
use keel_provenance::SessionFacts;

fn artifact(schema: &str, policies: &str) -> super::PolicyArtifact {
    super::PolicyArtifact {
        schema: schema.to_owned(),
        policies: policies.to_owned(),
        hash: super::hash_sources(schema, policies),
    }
}

fn released(schemas: &[&str]) -> String {
    schemas
        .iter()
        .map(|schema| super::hex_hash(&super::digest_bytes(schema.as_bytes())) + " test\n")
        .collect()
}

#[test]
fn every_shipped_schema_is_listed_as_released() {
    // The built-in schema must be listed, or a policy accepted under it
    // could not load. Changing the schema means adding a line.
    let built_in = super::hex_hash(&super::digest_bytes(SCHEMA.as_bytes()));
    assert!(
        super::RELEASED_SCHEMAS
            .lines()
            .any(|line| line.starts_with(&built_in))
    );
    let policy = StatefulPolicy::from_artifact(&artifact(SCHEMA, POLICIES), true).unwrap();
    assert_eq!(
        policy.artifact_hash(),
        super::hash_sources(SCHEMA, POLICIES)
    );
}

#[test]
fn an_accepted_policy_keeps_working_when_the_schema_grows() {
    // A policy accepted under an older schema, before the kernel sent
    // `own_domains`, still evaluates now that the kernel sends it, and
    // keeps the hash the operator accepted.
    let older = SCHEMA.replace("        own_domains: Set<String>,\n", "");
    assert_ne!(older, SCHEMA, "the test schema did not drop the attribute");
    let policies = "forbid (principal, action == Action::\"push\", resource) when {\n    context.floor < 0\n};";
    let accepted = artifact(&older, policies);
    let policy =
        StatefulPolicy::from_released(&accepted, true, &released(&[&older, SCHEMA])).unwrap();
    let mut facts = SessionFacts::default();
    facts.intent.allow_push_branch = true;
    assert!(policy.evaluate(Action::Push, &facts).is_ok());
    assert_eq!(policy.artifact_hash(), accepted.hash);
}

#[test]
fn an_accepted_policy_cannot_bring_its_own_schema() {
    // A schema no release shipped is refused, even one that would
    // validate its own policies.
    let own = SCHEMA.replace(
        "target_created_by_vertex: Bool,",
        "target_created_by_vertex: Bool,\n        operator_away_minutes: Long,",
    );
    let policies =
        "forbid (principal, action, resource) when {\n    context.operator_away_minutes > 0\n};";
    let Err(error) = StatefulPolicy::from_artifact(&artifact(&own, policies), true) else {
        panic!("an unreleased schema loaded");
    };
    assert!(error.to_string().contains("not one a Keel release shipped"));
    // Listed or not, its policies are checked under the built-in schema,
    // which does not declare the attribute.
    assert!(
        StatefulPolicy::from_released(&artifact(&own, policies), true, &released(&[&own, SCHEMA]))
            .is_err()
    );
}
