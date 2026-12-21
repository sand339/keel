#![doc = "An egress gate the operator answered names its host (PLAN D109)."]

use keel_audit::{AuditWriter, KernelAudit, Redactor, RunKey, read_verified_file};
use keel_kernel::{
    ActionClass, AuditEvent, AuditOutcome, AuditSink as _, GateDecision, GateTelemetry,
    PrincipalId, ProvenanceMode,
};
use std::fs;

#[test]
fn an_answered_egress_gate_names_its_host_without_target_recording() {
    let root = std::env::temp_dir().join(format!("keel-audit-gate-host-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir(&root).expect("scratch");
    let path = root.join("audit.ndjson");
    let mut audit = KernelAudit::new(
        AuditWriter::spawn(
            &path,
            "run-gate-host",
            RunKey::new([19; 32]),
            Redactor::new(Vec::<String>::new()).expect("redactor"),
        )
        .expect("writer"),
    );
    let gate = |decision, prompt_presented| GateTelemetry {
        time_to_decision_ms: 5,
        decision,
        floor_at_gate: 0,
        mode: ProvenanceMode::Floor,
        authority: "operator",
        prompt_presented,
    };
    let event = |action_id, class, gate| AuditEvent {
        action_id,
        principal: PrincipalId::new("vertex-1").expect("principal"),
        class,
        target_kind: "network",
        target_hash: [0x33; 32],
        target_detail: Some("GET pypi.org:443/simple/pyyaml/".to_owned()),
        target_host: Some("pypi.org:443".to_owned()),
        outcome: AuditOutcome::Attempted,
        intent: "egress-host",
        flow: "clean".to_owned(),
        origin: None,
        integrity: None,
        rules: vec!["intent:egress-host".to_owned()],
        want: vec!["egress:pypi.org".to_owned()],
        used: Vec::new(),
        gate,
        denial: None,
    };
    for (id, class, gate) in [
        (
            1,
            ActionClass::Egress,
            Some(gate(GateDecision::Approve, true)),
        ),
        (2, ActionClass::Egress, Some(gate(GateDecision::Deny, true))),
        (
            3,
            ActionClass::Egress,
            Some(gate(GateDecision::Deny, false)),
        ),
        (4, ActionClass::Egress, None),
        (
            5,
            ActionClass::GitPush,
            Some(gate(GateDecision::Approve, true)),
        ),
    ] {
        audit.record(event(id, class, gate)).expect("record action");
    }
    audit.shutdown().expect("clean shutdown");
    let records = read_verified_file(&path, &RunKey::new([19; 32])).expect("verified chain");
    let host = |id: u64| {
        records
            .iter()
            .find(|record| record.payload.action_id == Some(id))
            .and_then(|record| record.payload.fields.get("gate_host").cloned())
    };
    assert_eq!(host(1).as_deref(), Some("pypi.org:443"));
    assert_eq!(host(2).as_deref(), Some("pypi.org:443"));
    assert_eq!(host(3), None, "no operator saw it");
    assert_eq!(host(4), None, "no gate");
    assert_eq!(host(5), None, "not egress");
    assert!(
        records
            .iter()
            .all(|record| !record.payload.fields.contains_key("target")),
        "the path stays hashed"
    );
    fs::remove_dir_all(root).expect("remove scratch");
}
