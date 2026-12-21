//! The grant vocabulary (PLAN D110).
//!
//! Every place that reads a grant parses it here: the trusted runtime, both
//! policy compilers, and the launcher. A grant one of them accepts is a grant
//! all of them accept, with the same normal form.

use crate::registry::{self, Registry};

/// One authority an operator can admit at launch or in a policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Grant {
    /// `egress:HOST`: one exact DNS name. A launch flag may name a host of one
    /// label, which the operator then admits on purpose (D107).
    Egress(String),
    /// `registry:NAME`: a known registry's hosts, held to reads.
    Registry(&'static Registry),
    /// `push:branch`: pushes to the admitted repository.
    PushBranch,
    /// `push:ref:refs/heads/PATTERN`: narrows pushes to matching branches.
    PushRef(String),
    /// `pr:create`: pull requests on the admitted repository.
    PrCreate,
    /// `pr:target:BRANCH`: narrows pull requests to that base branch.
    PrTarget(String),
    /// `pr:draft`: a draft pull request that keeps the contract opens with no
    /// prompt (PLAN D114).
    PrDraft,
    /// `github:read-private-issues`.
    ReadPrivateIssues,
    /// `deny:force-push`: refuses force pushes instead of asking.
    DenyForcePush,
    /// `workspace:public`: the repository's content is not confidential.
    WorkspacePublic,
    /// `workspace:own`: the run starts from an accepted commit. Only a launch
    /// flag admits it, never a policy.
    WorkspaceOwn,
    /// `isolation:v8-sandboxed`.
    IsolationV8,
}

impl Grant {
    /// Parses one grant into its normal form. Host names and fixed names are
    /// lowercased; branch patterns keep their case, as Git ref names do.
    ///
    /// # Errors
    ///
    /// Returns an error naming the grant when it is not in the vocabulary or
    /// its argument is invalid.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if let Some(scope) = text.strip_prefix("push:ref:refs/heads/") {
            return valid_branch_scope(scope)
                .then(|| Self::PushRef(scope.to_owned()))
                .ok_or_else(|| format!("invalid branch scope in `{text}`"));
        }
        if let Some(scope) = text.strip_prefix("pr:target:") {
            return valid_branch_scope(scope)
                .then(|| Self::PrTarget(scope.to_owned()))
                .ok_or_else(|| format!("invalid branch scope in `{text}`"));
        }
        let lower = text.to_ascii_lowercase();
        if let Some(host) = lower.strip_prefix("egress:") {
            return dns_name(host)
                .map(Self::Egress)
                .ok_or_else(|| format!("egress grant requires one exact DNS host, got `{host}`"));
        }
        if let Some(name) = lower.strip_prefix("registry:") {
            return registry::registry(name).map(Self::Registry).ok_or_else(|| {
                let known: Vec<_> = registry::REGISTRIES
                    .iter()
                    .map(|entry| entry.name)
                    .collect();
                format!("unknown registry `{name}`; known: {}", known.join(", "))
            });
        }
        Ok(match lower.as_str() {
            "push:branch" => Self::PushBranch,
            "pr:create" => Self::PrCreate,
            "pr:draft" => Self::PrDraft,
            "github:read-private-issues" => Self::ReadPrivateIssues,
            "deny:force-push" => Self::DenyForcePush,
            "workspace:public" => Self::WorkspacePublic,
            "workspace:own" => Self::WorkspaceOwn,
            "isolation:v8-sandboxed" => Self::IsolationV8,
            _ => return Err(format!("unsupported grant `{text}`")),
        })
    }

    /// The grant's normal text, which `parse` reads back unchanged.
    #[must_use]
    pub fn render(&self) -> String {
        match self {
            Self::Egress(host) => format!("egress:{host}"),
            Self::Registry(entry) => format!("registry:{}", entry.name),
            Self::PushBranch => "push:branch".to_owned(),
            Self::PushRef(scope) => format!("push:ref:refs/heads/{scope}"),
            Self::PrCreate => "pr:create".to_owned(),
            Self::PrTarget(scope) => format!("pr:target:{scope}"),
            Self::PrDraft => "pr:draft".to_owned(),
            Self::ReadPrivateIssues => "github:read-private-issues".to_owned(),
            Self::DenyForcePush => "deny:force-push".to_owned(),
            Self::WorkspacePublic => "workspace:public".to_owned(),
            Self::WorkspaceOwn => "workspace:own".to_owned(),
            Self::IsolationV8 => "isolation:v8-sandboxed".to_owned(),
        }
    }

    /// The grants this one stands for: a registry is its hosts, and every
    /// other grant is itself.
    #[must_use]
    pub fn expand(self) -> Vec<Self> {
        match self {
            Self::Registry(entry) => entry
                .hosts
                .iter()
                .map(|host| Self::Egress((*host).to_owned()))
                .collect(),
            grant => vec![grant],
        }
    }

    /// Whether the grant only makes sense for one exact GitHub repository.
    #[must_use]
    pub fn needs_repository(&self) -> bool {
        matches!(
            self,
            Self::PushBranch
                | Self::PushRef(_)
                | Self::PrCreate
                | Self::PrTarget(_)
                | Self::PrDraft
                | Self::ReadPrivateIssues
        )
    }

    /// Whether admitting the grant needs the trusted task-admission screen.
    #[must_use]
    pub fn needs_task_admission(&self) -> bool {
        !matches!(self, Self::IsolationV8)
    }

    /// Whether a policy may carry the grant. `workspace:own` names a commit the
    /// operator accepts at launch, so no policy can admit it. A policy's egress
    /// host must be a public name: `localhost`, IP literals, and names of one
    /// label are launch-flag decisions only.
    #[must_use]
    pub fn in_policy(&self) -> bool {
        match self {
            Self::WorkspaceOwn => false,
            Self::Egress(host) => {
                host != "localhost"
                    && host.contains('.')
                    && host
                        .rsplit('.')
                        .next()
                        .is_some_and(|label| label.bytes().any(|byte| byte.is_ascii_alphabetic()))
            }
            _ => true,
        }
    }
}

/// Checks the rules that relate grants to each other.
///
/// # Errors
///
/// Returns an error when `pr:target:` appears without `pr:create`, or
/// `pr:draft` without both.
pub fn validate_set(grants: &[Grant]) -> Result<(), String> {
    let narrows = grants
        .iter()
        .any(|grant| matches!(grant, Grant::PrTarget(_)));
    if narrows && !grants.contains(&Grant::PrCreate) {
        return Err("pr:target narrows pr:create and requires it".to_owned());
    }
    if grants.contains(&Grant::PrDraft) && !(narrows && grants.contains(&Grant::PrCreate)) {
        return Err("pr:draft requires pr:create and a pr:target branch".to_owned());
    }
    Ok(())
}

/// A branch scope: Git-safe characters, an optional trailing `*`, no `..`.
fn valid_branch_scope(scope: &str) -> bool {
    let body = scope.strip_suffix('*').unwrap_or(scope);
    !body.is_empty()
        && scope.len() <= 200
        && !body.contains("..")
        && !body.starts_with('/')
        && body
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.'))
}

/// One exact DNS name, lowercased, without a trailing dot or wildcards.
fn dns_name(host: &str) -> Option<String> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels_valid = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    });
    (host.len() <= 253 && labels_valid).then_some(host)
}
