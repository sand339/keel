//! The redactor's limits on what it accepts.

use keel_audit::{AuditError, MIN_REDACTION_BYTES, Redactor};

#[test]
fn a_value_too_short_to_mask_is_refused_not_applied() {
    // A one-character key would replace that character in every field.
    assert!(matches!(
        Redactor::new(["x"]),
        Err(AuditError::InvalidRedaction)
    ));
    assert!(Redactor::new(["1234567"]).is_err());
    assert!(Redactor::new([""]).is_err());
    assert_eq!(MIN_REDACTION_BYTES, 8);

    let redactor = Redactor::new(["12345678"]).expect("eight bytes is enough");
    assert!(redactor.add(["short"]).is_err());
    assert_eq!(
        redactor.redact("/sessions/x/audit 12345678"),
        "/sessions/x/audit [REDACTED]"
    );
}
