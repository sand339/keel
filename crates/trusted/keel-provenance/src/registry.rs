//! Package registries an operator can admit by name (PLAN D108).
//!
//! One table has two readers. The launcher expands `--allow registry:NAME`
//! and suggests registries from the files in a workspace. The kernel holds
//! every host here to reads. A host can therefore not be admitted as a
//! registry without also being read-only.

/// A named package registry and the hosts its client reads from.
#[derive(Debug, Eq, PartialEq)]
pub struct Registry {
    /// The name an operator types after `registry:`.
    pub name: &'static str,
    /// Hosts the registry's client fetches metadata and packages from.
    pub hosts: &'static [&'static str],
}

/// Every registry Keel admits by name.
pub const REGISTRIES: &[Registry] = &[
    Registry {
        name: "cargo",
        hosts: &["crates.io", "index.crates.io", "static.crates.io"],
    },
    Registry {
        name: "npm",
        hosts: &["registry.npmjs.org", "registry.yarnpkg.com"],
    },
    Registry {
        name: "pypi",
        hosts: &["pypi.org", "files.pythonhosted.org"],
    },
    Registry {
        name: "go",
        hosts: &["proxy.golang.org", "sum.golang.org"],
    },
    Registry {
        name: "rubygems",
        hosts: &["rubygems.org", "index.rubygems.org"],
    },
    Registry {
        name: "maven",
        hosts: &["repo.maven.apache.org", "repo1.maven.org"],
    },
    Registry {
        name: "gradle",
        hosts: &[
            "plugins.gradle.org",
            "plugins-artifacts.gradle.org",
            "services.gradle.org",
            "downloads.gradle.org",
        ],
    },
    Registry {
        name: "nuget",
        hosts: &["api.nuget.org"],
    },
    Registry {
        name: "packagist",
        hosts: &["repo.packagist.org"],
    },
    Registry {
        name: "hex",
        hosts: &["repo.hex.pm"],
    },
];

/// The registry with this name, if Keel knows it.
#[must_use]
pub fn registry(name: &str) -> Option<&'static Registry> {
    REGISTRIES.iter().find(|registry| registry.name == name)
}

/// Whether a host belongs to a known registry, and so is held to reads.
#[must_use]
pub fn is_registry_host(host: &str) -> bool {
    REGISTRIES
        .iter()
        .any(|registry| registry.hosts.contains(&host))
}
