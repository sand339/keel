//! The shared registry table (PLAN D108).

use keel_provenance::registry::{REGISTRIES, is_registry_host, registry};
use std::collections::BTreeSet;

#[test]
fn names_and_hosts_are_unique_lowercase_dns_names() {
    let mut names = BTreeSet::new();
    let mut hosts = BTreeSet::new();
    for entry in REGISTRIES {
        assert!(names.insert(entry.name), "duplicate name {}", entry.name);
        assert!(!entry.hosts.is_empty(), "{} has no hosts", entry.name);
        for host in entry.hosts {
            assert!(hosts.insert(*host), "{host} is in two registries");
            assert!(host.contains('.'), "{host} is a single label");
            assert!(
                host.bytes().all(|byte| byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'-')),
                "{host} is not a lowercase DNS name"
            );
        }
    }
}

#[test]
fn lookups() {
    assert_eq!(
        registry("pypi").map(|entry| entry.hosts),
        Some(&["pypi.org", "files.pythonhosted.org"][..])
    );
    assert!(registry("PyPI").is_none());
    assert!(is_registry_host("sum.golang.org"));
    assert!(is_registry_host("repo.packagist.org"));
    assert!(!is_registry_host("pypi.org.attacker.example"));
    assert!(!is_registry_host("github.com"));
}
