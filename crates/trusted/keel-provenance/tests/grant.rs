//! The shared grant vocabulary (PLAN D110).

use keel_provenance::grant::{Grant, validate_set};

#[test]
fn every_grant_renders_to_text_that_parses_back() {
    for text in [
        "egress:docs.rs",
        "registry:pypi",
        "push:branch",
        "push:ref:refs/heads/agent/*",
        "pr:create",
        "pr:target:main",
        "pr:draft",
        "github:read-private-issues",
        "deny:force-push",
        "workspace:public",
        "workspace:own",
        "isolation:v8-sandboxed",
    ] {
        let grant = Grant::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"));
        assert_eq!(grant.render(), text);
        assert_eq!(Grant::parse(&grant.render()), Ok(grant));
    }
}

#[test]
fn hosts_and_names_are_lowercased_and_branches_keep_their_case() {
    assert_eq!(
        Grant::parse(" EGRESS:Docs.RS. "),
        Ok(Grant::Egress("docs.rs".to_owned()))
    );
    assert_eq!(Grant::parse("PR:Create"), Ok(Grant::PrCreate));
    assert_eq!(
        Grant::parse("pr:target:Release/1.x"),
        Ok(Grant::PrTarget("Release/1.x".to_owned()))
    );
}

#[test]
fn egress_takes_one_exact_dns_name() {
    for host in [
        "[::1]",
        "::1",
        "*.example.com",
        "-bad.example.com",
        "bad-.example.com",
        "a..example.com",
        "",
    ] {
        assert!(
            Grant::parse(&format!("egress:{host}")).is_err(),
            "{host} was admitted"
        );
    }
    let long = format!("{}.com", "a".repeat(64));
    assert!(Grant::parse(&format!("egress:{long}")).is_err());
}

#[test]
fn a_policy_names_only_public_hosts() {
    for host in [
        "vendor",
        "localhost",
        "10.0.0.1",
        "169.254.169.254",
        "example.123",
    ] {
        let grant = Grant::parse(&format!("egress:{host}")).unwrap();
        assert!(!grant.in_policy(), "{host} may appear in a policy");
    }
    assert!(Grant::parse("egress:docs.rs").unwrap().in_policy());
}

#[test]
fn branch_scopes_are_git_safe() {
    for scope in ["", "*", "/main", "a..b", "feature branch", "x;y"] {
        assert!(
            Grant::parse(&format!("pr:target:{scope}")).is_err(),
            "{scope:?}"
        );
        assert!(
            Grant::parse(&format!("push:ref:refs/heads/{scope}")).is_err(),
            "{scope:?}"
        );
    }
    assert!(Grant::parse("push:ref:main").is_err());
    assert!(Grant::parse(&format!("pr:target:{}", "a".repeat(201))).is_err());
}

#[test]
fn unknown_grants_and_registries_are_refused() {
    assert!(Grant::parse("egress").is_err());
    assert!(Grant::parse("push:everything").is_err());
    assert!(
        Grant::parse("registry:cpan")
            .unwrap_err()
            .contains("known: cargo")
    );
}

#[test]
fn a_registry_expands_to_its_hosts() {
    let hosts: Vec<_> = Grant::parse("registry:go")
        .unwrap()
        .expand()
        .iter()
        .map(Grant::render)
        .collect();
    assert_eq!(hosts, ["egress:proxy.golang.org", "egress:sum.golang.org"]);
    assert_eq!(Grant::PrCreate.expand(), [Grant::PrCreate]);
}

#[test]
fn properties() {
    assert!(Grant::PrTarget("main".to_owned()).needs_repository());
    assert!(!Grant::Egress("docs.rs".to_owned()).needs_repository());
    assert!(!Grant::IsolationV8.needs_task_admission());
    assert!(Grant::WorkspacePublic.needs_task_admission());
    assert!(!Grant::WorkspaceOwn.in_policy());
    assert!(Grant::DenyForcePush.in_policy());
}

#[test]
fn a_target_needs_create() {
    let target = Grant::PrTarget("main".to_owned());
    assert!(validate_set(std::slice::from_ref(&target)).is_err());
    assert!(validate_set(&[target, Grant::PrCreate]).is_ok());
    assert!(validate_set(&[]).is_ok());
    let target = Grant::PrTarget("main".to_owned());
    assert!(validate_set(&[Grant::PrDraft, Grant::PrCreate]).is_err());
    assert!(validate_set(&[Grant::PrDraft, target.clone()]).is_err());
    assert!(validate_set(&[Grant::PrDraft, Grant::PrCreate, target]).is_ok());
}
