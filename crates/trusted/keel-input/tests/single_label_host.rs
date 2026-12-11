#![doc = "A dotless host the operator did not admit is refused without a prompt (D107)."]

use keel_audit::{RunKey, read_verified_file};
use keel_input::RuntimeIntent;
use keel_kernel::{EGRESS_ALLOWED, EGRESS_DENIED};
use std::{
    ffi::OsString,
    fs,
    io::{Read as _, Write as _},
    os::unix::net::UnixStream,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

fn connect(socket: &Path, host: &str) -> u8 {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream.write_all(b"KEEL-EGRESS-V2\0").unwrap();
    stream
        .write_all(&u16::try_from(host.len()).unwrap().to_be_bytes())
        .unwrap();
    stream.write_all(host.as_bytes()).unwrap();
    stream.write_all(&80_u16.to_be_bytes()).unwrap();
    // Plain HTTP on port 80, as `curl http://NAME` sends it.
    stream.write_all(&[3]).unwrap();
    let mut response = Vec::new();
    let mut byte = [0_u8; 1];
    while response.len() < 2 && stream.read(&mut byte).unwrap() == 1 {
        response.push(byte[0]);
        if byte[0] == EGRESS_DENIED || byte[0] == EGRESS_ALLOWED {
            break;
        }
    }
    *response.last().unwrap()
}

#[test]
fn a_file_name_glob_expanded_into_hosts_is_refused_without_prompts() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("keel-single-label-{nonce:x}"));
    fs::create_dir(&root).unwrap();
    let path = root.join("request.json");
    fs::write(
        &path,
        r#"{"session_id":"single-label","allow":["egress:vendor"],"provenance":"floor","harness":"none","harness_args":[]}"#,
    )
    .unwrap();
    let mut intent = RuntimeIntent::from_runtime_arguments(&[
        OsString::from("run"),
        OsString::from("--request"),
        path.into_os_string(),
    ])
    .unwrap();
    intent.admit_task();
    let broker = intent.start_kernel_broker().unwrap();
    // What `curl http://*` became in the 2026-12-09 simulation. The
    // root-anchored `files.` never reaches the kernel: request parsing
    // refuses it first.
    assert_eq!(connect(broker.socket_path(), "files"), EGRESS_DENIED);
    assert_eq!(connect(broker.socket_path(), "files."), EGRESS_DENIED);
    // A dotless name the operator named is theirs to allow.
    let vendor = connect(broker.socket_path(), "vendor");
    let (audit, key) = (
        broker.audit_path().to_owned(),
        broker.audit_key_path().to_owned(),
    );
    broker.shutdown().unwrap();

    let key = RunKey::from_hex(&fs::read_to_string(key).unwrap()).unwrap();
    let records = read_verified_file(&audit, &key).unwrap();
    assert_eq!(vendor, EGRESS_ALLOWED);
    let refused = records
        .iter()
        .filter(|record| {
            record.payload.event == "kernel.action"
                && record.payload.fields.get("rules").map(String::as_str)
                    == Some(r#"["kernel:single-label-host"]"#)
                && !record.payload.fields.contains_key("prompt_presented")
        })
        .count();
    assert_eq!(refused, 1, "the refusal is structural, not a prompt");
    fs::remove_dir_all(root).unwrap();
}
