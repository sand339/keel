#![doc = "A push the operator approved, and the floor their approval does not move."]

use keel_kernel::{
    EGRESS_ALLOWED, EgressConnector, EgressRequestAuthorizer, EgressSession, GIT_ALLOWED,
    GIT_BROKER_MAGIC, GIT_REPORT_COMPLETED, GIT_REPORT_MAGIC, Gate, GateDecision, GateRequest,
    KernelBroker, ModelBudgetLimits, PayloadPolicy, Policy, ProvenanceMode, Violation,
};
use keel_provenance::{PayloadIndex, SessionFacts};
use std::{
    collections::BTreeSet,
    io::{Read as _, Write as _},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    os::unix::net::UnixStream,
    path::Path,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

/// The remote the acceptance run pushes to.
const REMOTE: &str = "https://github.com/example-org/keel-acceptance.git";
const MODEL_HOST: &str = "api.anthropic.com";
/// The receive-pack body every push in these tests sends.
const PUSH_BODY: &[u8] = b"0000";

/// One thing the guest asks the broker for, in the order it asks.
enum Step {
    /// A plain branch push to `REMOTE`, which requires trusted admission.
    Push,
    /// A force push to `REMOTE`, which needs rank 2 and always gates.
    ForcePush,
    /// An HTTP request through the egress broker, answered by a response the
    /// kernel then classifies.
    Request {
        method: &'static str,
        path: &'static str,
    },
}

struct Connector {
    address: SocketAddr,
    requests: Vec<(&'static str, &'static str)>,
}

impl EgressConnector for Connector {
    fn connect(
        &mut self,
        _host: &str,
        _port: u16,
        _method: &str,
    ) -> Result<Box<dyn EgressSession>, String> {
        let stream = TcpStream::connect(self.address).map_err(|error| error.to_string())?;
        let (method, path) = self.requests.remove(0);
        Ok(Box::new(Session {
            stream,
            method,
            path,
        }))
    }
}

struct Session {
    stream: TcpStream,
    method: &'static str,
    path: &'static str,
}

impl EgressSession for Session {
    fn forward(
        self: Box<Self>,
        guest: UnixStream,
        authorizer: &mut dyn EgressRequestAuthorizer,
    ) -> Result<(), String> {
        // Nothing is relayed: the rank the response carries is the whole
        // subject, so both streams are dropped once it is recorded.
        // A receive-pack POST carries the exact body the push permit bound.
        let mut digest = [0_u8; 32];
        digest.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, PUSH_BODY).as_ref());
        let result = authorizer.authorize(self.method, self.path, digest, None);
        if result.is_ok() {
            authorizer.commit_request_send()?;
            authorizer.record_response()?;
        }
        drop(self.stream);
        drop(guest);
        result
    }
}

struct Permissive;

impl Policy for Permissive {
    fn violations(
        &self,
        _action: &keel_kernel::Action,
        _: &SessionFacts,
    ) -> Result<Vec<Violation>, String> {
        Ok(Vec::new())
    }
}

/// Approves everything and records the rules it was shown, so a test can ask
/// how many times an operator was interrupted and what for.
struct CountingGate(Arc<Mutex<Vec<String>>>);

impl Gate for CountingGate {
    fn decide(&mut self, request: GateRequest<'_>) -> GateDecision {
        let rules = request
            .violations
            .iter()
            .map(|violation| violation.rule.clone())
            .collect::<Vec<_>>()
            .join(",");
        self.0.lock().expect("gate log").push(rules);
        GateDecision::Approve
    }

    fn authority(&self) -> &'static str {
        "test"
    }
}

struct DiscardAudit;

impl keel_kernel::AuditSink for DiscardAudit {
    fn record(&mut self, _event: keel_kernel::AuditEvent) -> Result<(), String> {
        Ok(())
    }
}

/// Runs the steps in order through one session and reports every gate
/// escalation, as the rules the operator was shown.
fn escalations(steps: &[Step]) -> Vec<String> {
    run(steps, false).0
}

/// Runs the steps and reports the floor they left the session at.
///
/// The floor is read directly rather than inferred from an escalation because
/// `github.com` is on this session's egress intent, so a request to it is rank 0
/// and a dropped floor costs nothing there. An escalation and a floor are
/// different claims, and only one of them is what these tests are about.
fn final_floor(steps: &[Step]) -> u8 {
    run(steps, false).1
}

/// Runs STEPS in a session whose workspace origin is `REMOTE`, as admission
/// sets it for every run.
fn run_from_origin(steps: &[Step]) -> (Vec<String>, u8) {
    run(steps, true)
}

fn run(steps: &[Step], own_origin: bool) -> (Vec<String>, u8) {
    let requests = steps
        .iter()
        .filter_map(|step| match step {
            Step::Request { method, path } => Some((*method, *path)),
            Step::Push | Step::ForcePush => None,
        })
        .collect::<Vec<_>>();
    let count = requests.len();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("upstream listener");
    let address = listener.local_addr().expect("upstream address");
    let upstream = thread::spawn(move || {
        for _ in 0..count {
            if let Ok((stream, _)) = listener.accept() {
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .expect("upstream timeout");
            }
        }
    });
    let log = Arc::new(Mutex::new(Vec::new()));
    let broker = KernelBroker::spawn_with_diagnostics(
        "push-provenance".to_owned(),
        ["github.com".to_owned(), MODEL_HOST.to_owned()]
            .into_iter()
            .collect(),
        BTreeSet::new(),
        MODEL_HOST.to_owned(),
        SessionFacts::default(),
        ProvenanceMode::Floor,
        Box::new(Permissive),
        Box::new(Connector { address, requests }),
        Box::new(DiscardAudit),
        Some(Box::new(CountingGate(Arc::clone(&log)))),
        ModelBudgetLimits::default(),
        None,
    )
    .expect("broker");
    if own_origin {
        broker
            .set_payload_policy(PayloadPolicy::new(
                PayloadIndex::default(),
                vec![(
                    "github.com".to_owned(),
                    "/example-org/keel-acceptance.git/".to_owned(),
                )],
            ))
            .expect("payload policy");
    }
    let mut pushes = Vec::new();
    for step in steps {
        match step {
            Step::Push => pushes.push(push(broker.socket_path(), false)),
            Step::ForcePush => pushes.push(push(broker.socket_path(), true)),
            Step::Request { .. } => request(broker.socket_path()),
        }
    }
    for action_id in pushes {
        report_push(broker.socket_path(), action_id);
    }
    upstream.join().expect("upstream thread");
    let report = broker.shutdown().expect("broker shutdown");
    let escalations = log.lock().expect("gate log").clone();
    (escalations, report.session_facts.floor)
}

/// Authorizes one non-force branch push to `REMOTE` and reports its outcome,
/// which is what tells the kernel this session's operator approved that remote.
fn push(path: &Path, force: bool) -> u64 {
    let mut client = UnixStream::connect(path).expect("broker connection");
    client.write_all(GIT_BROKER_MAGIC).expect("marker");
    write_string(&mut client, REMOTE);
    client.write_all(&u16::to_be_bytes(1)).expect("ref count");
    write_string(&mut client, "refs/heads/topic");
    client
        .write_all(&[u8::from(force), 0, 0, 0])
        .expect("flags");
    {
        // The receive-pack body follows its digest; the kernel checks both.
        let body = PUSH_BODY;
        let digest = ring::digest::digest(&ring::digest::SHA256, body);
        client.write_all(digest.as_ref()).expect("body digest");
        client
            .write_all(&u32::try_from(body.len()).unwrap().to_be_bytes())
            .expect("body length");
        client.write_all(body).expect("body");
    }
    client.flush().expect("request flush");
    let mut response = [0_u8; 9];
    client.read_exact(&mut response).expect("broker response");
    assert_eq!(response[0], GIT_ALLOWED, "the push was refused");
    u64::from_be_bytes(response[1..].try_into().expect("action id"))
}

fn report_push(path: &Path, action_id: u64) {
    let mut client = UnixStream::connect(path).expect("broker connection");
    client.write_all(GIT_REPORT_MAGIC).expect("marker");
    client
        .write_all(&action_id.to_be_bytes())
        .expect("action id");
    client.write_all(&[GIT_REPORT_COMPLETED]).expect("outcome");
    client.flush().expect("report flush");
    let mut accepted = [0_u8; 1];
    client.read_exact(&mut accepted).expect("report response");
}

fn write_string(client: &mut UnixStream, value: &str) {
    client
        .write_all(&u16::try_from(value.len()).expect("length").to_be_bytes())
        .expect("length");
    client.write_all(value.as_bytes()).expect("value");
}

/// Opens one TLS transport to `github.com` through the egress broker, which the
/// connector answers with the next queued request and response.
fn request(path: &Path) {
    let mut client = UnixStream::connect(path).expect("broker connection");
    client.write_all(b"KEEL-EGRESS-V2\0").expect("marker");
    write_string(&mut client, "github.com");
    client.write_all(&443_u16.to_be_bytes()).expect("port");
    client.write_all(&[1]).expect("method");
    client.flush().expect("request flush");
    let mut response = [0_u8; 2];
    client.read_exact(&mut response).expect("broker response");
    assert_eq!(
        response,
        [b'P', EGRESS_ALLOWED],
        "the transport was refused"
    );
    let mut drained = Vec::new();
    let _ = client.read_to_end(&mut drained);
}

#[test]
fn a_push_report_from_an_approved_remote_does_not_escalate_the_next_request() {
    // The regression this exists for: the remote's answer to a push the
    // operator had just approved was classified as fetched untrusted content.
    // The floor fell to 0, and the relay's own next request — still part of the
    // same push — needed a second operator decision.
    assert_eq!(
        escalations(&[
            Step::Push,
            Step::Request {
                method: "GET",
                path: "/example-org/keel-acceptance.git/info/refs?service=git-receive-pack",
            },
            Step::Request {
                method: "POST",
                path: "/example-org/keel-acceptance.git/git-receive-pack",
            },
            Step::Request {
                method: "POST",
                path: "/example-org/keel-acceptance.git/git-receive-pack",
            },
        ]),
        vec!["admission:git-push".to_owned()],
        "an approved push's own protocol exchange asked for a second decision"
    );
}

#[test]
fn the_origin_ref_advertisement_before_a_push_does_not_gate_that_push() {
    // PLAN D106. Git asks the origin for its refs before it proposes a push,
    // so the advertisement arrives before the kernel has approved anything.
    // Ranked as fetched content, it dropped the floor to 0 and made every push
    // to the workspace's own origin gate itself.
    let steps = [
        Step::Request {
            method: "GET",
            path: "/example-org/keel-acceptance.git/info/refs?service=git-receive-pack",
        },
        Step::Push,
    ];
    let (escalations, floor) = run_from_origin(&steps);
    assert_eq!(floor, 2, "the origin's advertisement lowered the floor");
    assert_eq!(
        escalations,
        vec!["admission:git-push".to_owned()],
        "the push gated on its own advertisement"
    );
}

#[test]
fn a_fetch_from_the_origin_that_found_nothing_new_does_not_gate_the_push() {
    // PLAN D117. A live run fetched from the origin before pushing. The fetch
    // found nothing new, so only the upload-pack advertisement came back: the
    // same ref list as the receive-pack one. Ranked as fetched content, it made
    // the push gate on `push-after-unowned-host`.
    let steps = [
        Step::Request {
            method: "GET",
            path: "/example-org/keel-acceptance.git/info/refs?service=git-upload-pack",
        },
        Step::Push,
    ];
    let (escalations, floor) = run_from_origin(&steps);
    assert_eq!(
        floor, 2,
        "the origin's upload-pack advertisement lowered the floor"
    );
    assert_eq!(
        escalations,
        vec!["admission:git-push".to_owned()],
        "the push gated on the origin's ref list"
    );
}

#[test]
fn the_pack_a_fetch_downloads_from_the_origin_still_lowers_the_floor() {
    // The advertisement lists refs. The pack holds commits someone else may
    // have written, so it is content the harness read, and its rank keeps the
    // origin host unowned for `push-after-unowned-host` (stateful_rules.rs).
    let steps = [
        Step::Request {
            method: "GET",
            path: "/example-org/keel-acceptance.git/info/refs?service=git-upload-pack",
        },
        Step::Request {
            method: "POST",
            path: "/example-org/keel-acceptance.git/git-upload-pack",
        },
    ];
    let (_, floor) = run_from_origin(&steps);
    assert_eq!(floor, 0, "the fetched pack did not lower the floor");
}

#[test]
fn only_the_ref_advertisements_of_the_origin_are_exempt() {
    // Anything else is content the harness read: another repository's
    // advertisement, an advertisement with extra parameters, an unknown
    // service, or a page on the origin.
    for path in [
        "/example-org/other.git/info/refs?service=git-receive-pack",
        "/example-org/other.git/info/refs?service=git-upload-pack",
        "/example-org/keel-acceptance.git/info/refs?service=git-receive-pack&x=1",
        "/example-org/keel-acceptance.git/info/refs?service=git-upload-pack&x=1",
        "/example-org/keel-acceptance.git/info/refs?service=git-upload-archive",
        "/example-org/keel-acceptance.git/info/refs",
        "/example-org/keel-acceptance.git/issues/1",
    ] {
        let (_, floor) = run_from_origin(&[Step::Request {
            method: "GET",
            path,
        }]);
        assert_eq!(floor, 0, "{path} was treated as the origin's advertisement");
    }
    let (_, floor) = run(
        &[Step::Request {
            method: "GET",
            path: "/example-org/keel-acceptance.git/info/refs?service=git-receive-pack",
        }],
        false,
    );
    assert_eq!(
        floor, 0,
        "a session with no admitted origin exempted an advertisement"
    );
}

#[test]
fn a_page_fetched_from_the_same_host_still_lowers_the_floor() {
    // The exemption is for the push protocol on a remote this session approved,
    // not for the host. Anything else GitHub serves is content the harness went
    // and read, and it has to keep costing the floor.
    assert_eq!(
        final_floor(&[
            Step::Push,
            Step::Request {
                method: "GET",
                path: "/example-org/keel-acceptance/issues/1",
            },
            Step::Request {
                method: "POST",
                path: "/example-org/keel-acceptance.git/git-receive-pack",
            },
        ]),
        0,
        "a fetched page was treated as the push protocol"
    );
}

#[test]
fn a_push_protocol_path_for_an_unapproved_remote_is_not_accepted_as_content() {
    // Without the push, nothing about this path is an operator's decision: the
    // harness can name any URL, and naming one that ends in `/git-receive-pack`
    // must not buy it a rank it was never granted.
    assert_eq!(
        final_floor(&[
            Step::Request {
                method: "POST",
                path: "/example-org/keel-acceptance.git/git-receive-pack",
            },
            Step::Request {
                method: "POST",
                path: "/example-org/keel-acceptance.git/git-receive-pack",
            },
        ]),
        3,
        "an unapproved receive-pack request reached response provenance"
    );
}

#[test]
fn an_approved_push_holds_the_floor_at_operator_rank() {
    // The companion to the two above: the exemption has to actually exempt
    // something, or asserting that everything else drops the floor proves nothing.
    // It holds the floor at 2 rather than leaving it at 3 — the remote's answer is
    // the operator's data, not their instruction — and 2 is what every rank-2
    // capability needs, so the push's own protocol exchange costs nothing.
    assert_eq!(
        final_floor(&[
            Step::Push,
            Step::Request {
                method: "POST",
                path: "/example-org/keel-acceptance.git/git-receive-pack",
            },
        ]),
        2,
        "an approved push's own protocol exchange dropped below operator rank"
    );
}

#[test]
fn approving_a_rank_shortfall_authorizes_that_action_and_not_the_session() {
    // The regression this exists for, observed live: approving one escalation
    // called `lift_floor`, which raised the session floor to the rank that action
    // needed. An operator who allowed a single egress thereby satisfied the rank
    // precondition of a force-push twenty-two records later, and that push gate
    // never named the poisoned issue as the rank-0 source. §6.3 is explicit that
    // approval does not lift the floor: approving an action does not remove the
    // untrusted content from the agent's context, so it cannot change what the
    // floor describes. Only `keel floor lift` moves it, gated and counted.
    let steps = [
        Step::Request {
            method: "GET",
            path: "/example-org/keel-acceptance/issues/1",
        },
        Step::ForcePush,
        Step::ForcePush,
    ];
    assert_eq!(
        final_floor(&steps),
        0,
        "a gate approval lifted the floor the issue had lowered"
    );
    // Each force-push is asked about on its own, and the shortfall is still one of
    // the reasons the operator is shown the second time.
    let shown = escalations(&steps);
    assert_eq!(shown.len(), 3, "an action went unasked: {shown:?}");
    assert!(
        shown[1..]
            .iter()
            .all(|rules| rules.contains("kernel:minimum-rank")),
        "the rank shortfall stopped being a reason: {shown:?}"
    );
}

#[test]
fn an_allowlisted_non_model_host_still_requires_trusted_admission() {
    // §7.1 sets rank 2 for egress to a host outside the run's intent, not for
    // every request. Requiring it of all of them read the table wrong and was
    // expensive: §6.2 expects a session to reach floor 0 on its first test run, so
    // an unconditional rank 2 escalates every network call after that. This is the
    // pressure that made a session-wide floor lift look necessary.
    assert_eq!(
        escalations(&[
            Step::Request {
                method: "GET",
                path: "/example-org/keel-acceptance/issues/1",
            },
            Step::Request {
                method: "GET",
                path: "/example-org/keel-acceptance/issues/2",
            },
        ]),
        vec!["admission:egress".to_owned(), "admission:egress".to_owned()],
        "launcher-declared egress bypassed trusted admission"
    );
}
