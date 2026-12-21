use super::{
    DEFAULT_IDLE_TIMEOUT, MAX_DETACHED_OUTPUT, completed_exit_status, idle_expired, idle_limit,
    launcher_sandbox_profile, persist_exit_status, remember_detached_output, resolved_result_path,
};
use nix::sys::termios::{InputFlags, LocalFlags};
use std::{
    fs::File,
    io::{Read as _, Write as _},
    os::unix::fs::PermissionsExt as _,
    os::unix::net::UnixStream,
    path::Path,
    process::Command,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[test]
fn admission_pty_echoes_input_and_maps_return_to_newline() {
    let pty = nix::pty::openpty(None, None).unwrap();
    super::prepare_slave_terminal(&pty.slave).unwrap();
    let mode = nix::sys::termios::tcgetattr(&pty.slave).unwrap();
    assert!(mode.input_flags.contains(InputFlags::ICRNL));
    assert!(mode.local_flags.contains(LocalFlags::ECHO));
}

#[test]
fn launcher_sandbox_can_execute_its_renderer() {
    let profile = launcher_sandbox_profile(
        Path::new("/install/bin/keel-render-spike"),
        Path::new("/start"),
        Path::new("/workspaces"),
        Path::new("/state/selection.json"),
    );

    assert!(profile.contains("(literal \"/install/bin/keel-render-spike\")"));
    assert!(profile.contains("(subpath \"/start\")"));
    assert!(!profile.contains("/usr/bin/git"));
    assert!(!profile.contains("/usr/libexec/git-core"));
}

#[test]
fn launcher_result_resolves_a_symbolic_link_in_its_directory() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let real = std::env::temp_dir().join(format!("keel-launcher-real-{nonce:x}"));
    let link = std::env::temp_dir().join(format!("keel-launcher-link-{nonce:x}"));
    std::fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();

    let resolved = resolved_result_path(&link.join("selection.json")).unwrap();
    let expected = real.canonicalize().unwrap().join("selection.json");
    let profile = launcher_sandbox_profile(
        Path::new("/install/bin/keel-render-spike"),
        Path::new("/start"),
        Path::new("/workspaces"),
        &resolved,
    );

    std::fs::remove_file(&link).unwrap();
    std::fs::remove_dir(&real).unwrap();
    assert_eq!(resolved, expected);
    assert!(profile.contains(&format!("(literal \"{}\")", expected.display())));
    assert!(resolved_result_path(Path::new("/")).is_err());
}

#[test]
fn detached_output_keeps_only_the_newest_bounded_bytes() {
    let mut output = vec![b'a'; MAX_DETACHED_OUTPUT - 2];
    remember_detached_output(&mut output, b"bcde");
    assert_eq!(output.len(), MAX_DETACHED_OUTPUT);
    assert_eq!(&output[output.len() - 4..], b"bcde");

    remember_detached_output(&mut output, &vec![b'z'; MAX_DETACHED_OUTPUT + 1]);
    assert_eq!(output, vec![b'z'; MAX_DETACHED_OUTPUT]);
}

#[test]
fn completed_status_survives_until_a_late_attach_reads_it() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("keel-session-exit-{nonce:x}"));
    let status = Command::new("/usr/bin/false").status().unwrap();

    persist_exit_status(&path, status).unwrap();

    assert_eq!(completed_exit_status(&path).unwrap(), Some(1));
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn stop_requests_cooperative_runtime_shutdown() {
    let pty = nix::pty::openpty(None, None).unwrap();
    super::prepare_slave_terminal(&pty.slave).unwrap();
    let mut terminal = File::from(pty.master);
    let mut runtime = File::from(pty.slave);
    let (mut client, server) = UnixStream::pair().unwrap();
    client.write_all(b"STOP\n").unwrap();
    let mut attached = None;
    let mut attached_once = false;
    let mut detached_output = Vec::new();

    // The requester is held, not answered, until the receipt is durable.
    let stopper = super::serve_client(
        server,
        &mut terminal,
        &mut attached,
        &mut attached_once,
        &mut detached_output,
    )
    .unwrap();
    assert!(stopper.is_some());

    let mut shutdown = [0_u8; 2];
    runtime.read_exact(&mut shutdown).unwrap();
    assert_eq!(shutdown, keel_input::encode_shutdown());
    let mut response = [0_u8; 9];
    client.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"STOPPING\n");
}

#[test]
fn idle_limit_defaults_and_only_an_explicit_zero_disables_it() {
    assert_eq!(idle_limit(None), Some(DEFAULT_IDLE_TIMEOUT));
    assert_eq!(idle_limit(Some("90")), Some(Duration::from_secs(90)));
    assert_eq!(idle_limit(Some("0")), None);
    assert_eq!(
        idle_limit(Some("forever")),
        Some(DEFAULT_IDLE_TIMEOUT),
        "a malformed value keeps the limit"
    );
}

#[test]
fn only_a_detached_session_silent_past_its_limit_is_idle() {
    let silent = Instant::now().checked_sub(Duration::from_mins(2)).unwrap();
    let limit = Some(Duration::from_mins(1));
    assert!(idle_expired(limit, false, silent));
    assert!(
        !idle_expired(limit, true, silent),
        "an attached session is never idle"
    );
    assert!(!idle_expired(limit, false, Instant::now()));
    assert!(
        !idle_expired(None, false, silent),
        "a disabled limit never expires"
    );
}
