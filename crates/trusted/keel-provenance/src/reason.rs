//! Every reason that can stop an action, and its tier (PLAN D110).
//!
//! The kernel reads the tier to decide whether a reason refuses or asks, and
//! the approvals report reads it to decide what it may suggest as policy.

/// What happens to an action that carries a reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tier {
    /// A grant can admit the action for good, and the report may suggest one.
    Standing,
    /// The operator answers each time. The report counts it and never drafts
    /// a grant for it.
    PromptOnly,
    /// Refused with no prompt.
    Never,
    /// Follows the reasons it was derived from: `kernel:minimum-rank` asks
    /// only while a reason that needed the rank is present.
    Derived,
}

/// The reasons the trusted code names, each with its tier. A test fails when
/// the kernel, a built-in Cedar rule, or a refusal names a reason missing here.
pub const REASONS: &[(&str, Tier)] = &[
    ("intent:egress-host", Tier::Standing),
    ("admission:egress", Tier::Standing),
    ("admission:git-push", Tier::Standing),
    ("push-without-structured-intent", Tier::Standing),
    ("kernel:stateful-policy-required", Tier::Standing),
    ("intent:push-ref", Tier::Standing),
    ("intent:pr-create", Tier::Standing),
    ("intent:pr-target", Tier::Standing),
    ("kernel:minimum-rank", Tier::Derived),
    ("admission:pr-create", Tier::PromptOnly),
    ("pr:draft-contract", Tier::PromptOnly),
    ("kernel:gate-required", Tier::PromptOnly),
    ("push-after-unowned-host", Tier::PromptOnly),
    ("intent:registry-write", Tier::PromptOnly),
    ("payload:flow", Tier::PromptOnly),
    ("payload:integrity", Tier::PromptOnly),
    ("origin:workspace-code", Tier::PromptOnly),
    ("bulk-write-preexisting", Tier::PromptOnly),
    ("write-after-registry-contact", Tier::PromptOnly),
    ("repeated-denials-same-scope", Tier::PromptOnly),
    ("cedar:default-deny", Tier::PromptOnly),
    ("egress:model-endpoint", Tier::Never),
    ("kernel:model-budget", Tier::Never),
    ("kernel:budget", Tier::Never),
    ("kernel:loop-detected", Tier::Never),
    ("kernel:changed-during-approval", Tier::Never),
    ("kernel:forbidden-network", Tier::Never),
    ("kernel:out-of-scope", Tier::Never),
    ("kernel:single-label-host", Tier::Never),
    ("kernel:unknown-channel", Tier::Never),
    ("kernel:principal-mismatch", Tier::Never),
    ("kernel:channel-class-mismatch", Tier::Never),
    ("kernel:target-shape", Tier::Never),
    ("kernel:protected-state", Tier::Never),
];

/// The tier of one reason. Any `deny:` reason never asks. A rule from an
/// accepted policy (`policy:ID`) asks each time, and so does a reason this
/// table does not name, which is what the kernel did before tiers existed.
#[must_use]
pub fn tier(reason: &str) -> Tier {
    if reason.starts_with("deny:") {
        return Tier::Never;
    }
    REASONS
        .iter()
        .find(|(name, _)| *name == reason)
        .map_or(Tier::PromptOnly, |(_, tier)| *tier)
}
