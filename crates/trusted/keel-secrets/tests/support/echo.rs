//! PLAN D118: a credential that a host echoes does not reach the guest, and a
//! guest request that carries one is refused.

use super::echo::{Echoes, FRAGMENT};
use super::*;
use keel_kernel::EgressRequestAuthorizer;
use std::net::Ipv4Addr;

const TOKEN: &str = "ghp_R3alT0kenV4lue/With+Sl4sh=AndMoreChars0123456789";

/// Reads one chunk per call, so a test controls where reads split.
struct Chunks(Vec<Vec<u8>>);

impl std::io::Read for Chunks {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.0.is_empty() {
            return Ok(0);
        }
        let chunk = self.0.remove(0);
        buffer[..chunk.len()].copy_from_slice(&chunk);
        Ok(chunk.len())
    }
}

fn relay(echoes: &Echoes, chunks: Vec<Vec<u8>>) -> Result<Vec<u8>, TlsError> {
    let mut delivered = Vec::new();
    relay_http_response_with_observation(
        &mut Chunks(chunks),
        &mut delivered,
        "test",
        echoes,
        || Ok(()),
    )
    .map_err(|failure| failure.error)?;
    Ok(delivered)
}

fn sized(body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

fn split(response: &[u8], at: usize) -> Vec<Vec<u8>> {
    vec![response[..at].to_vec(), response[at..].to_vec()]
}

fn holds_fragment(delivered: &[u8]) -> bool {
    TOKEN
        .as_bytes()
        .windows(FRAGMENT)
        .any(|fragment| delivered.windows(FRAGMENT).any(|window| window == fragment))
}

/// Every form honest servers use, as a server would write it into a body.
fn encodings() -> Vec<(&'static str, Vec<u8>)> {
    let token = TOKEN.as_bytes();
    let percent = TOKEN
        .replace('/', "%2F")
        .replace('+', "%2B")
        .replace('=', "%3D");
    let mut stream_prefix = b"{\"echo\":\"".to_vec();
    stream_prefix.extend_from_slice(token);
    stream_prefix.extend_from_slice(b"\"}");
    vec![
        ("raw", token.to_vec()),
        ("percent upper", percent.into_bytes()),
        (
            "percent lower",
            TOKEN
                .replace('/', "%2f")
                .replace('+', "%2b")
                .replace('=', "%3d")
                .into_bytes(),
        ),
        ("json slash", TOKEN.replace('/', "\\/").into_bytes()),
        (
            "html extended",
            TOKEN
                .replace('/', "&#x2F;")
                .replace('+', "&#43;")
                .replace('=', "&#61;")
                .into_bytes(),
        ),
        ("hex", encode_lower_hex(token).into_bytes()),
        (
            "hex upper",
            encode_lower_hex(token).to_uppercase().into_bytes(),
        ),
        ("base64", keel_audit::standard_base64(token).into_bytes()),
        // Inside a larger base64 blob, at each alignment: Bedrock's event
        // stream carries each event as base64 of JSON.
        (
            "base64 in stream, offset 1",
            keel_audit::standard_base64(&[b"x", &stream_prefix[..]].concat()).into_bytes(),
        ),
        (
            "base64 in stream, offset 2",
            keel_audit::standard_base64(&[b"xy", &stream_prefix[..]].concat()).into_bytes(),
        ),
        (
            "url-safe base64",
            keel_audit::standard_base64(token)
                .replace('+', "-")
                .replace('/', "_")
                .into_bytes(),
        ),
        ("truncated", token[..24].to_vec()),
    ]
}

fn contains_form(delivered: &[u8], echoes: &Echoes) -> bool {
    echoes.occurs_in(delivered)
}

#[test]
fn an_echoed_credential_is_masked_in_every_form_at_every_split() {
    let echoes = Echoes::new([TOKEN.as_bytes()]);
    for (name, encoded) in encodings() {
        let mut body = b"{\"message\":\"bad credential ".to_vec();
        body.extend_from_slice(&encoded);
        body.extend_from_slice(b" for this request\"}");
        let response = sized(&body);
        for at in 1..response.len() {
            let delivered = relay(&echoes, split(&response, at)).unwrap();
            assert_eq!(
                delivered.len(),
                response.len(),
                "{name} at {at}: the length changed"
            );
            assert!(
                !contains_form(&delivered, &echoes),
                "{name} at {at}: a form reached the guest"
            );
            assert!(
                !holds_fragment(&delivered),
                "{name} at {at}: a fragment reached the guest"
            );
            assert!(
                delivered.ends_with(b" for this request\"}"),
                "{name} at {at}: the tail was lost"
            );
        }
    }
}

#[test]
fn at_most_three_bytes_of_a_split_echo_leave_before_it_is_recognized() {
    // A read boundary inside an occurrence: the first part is held back, and
    // the whole is masked once the rest arrives.
    let echoes = Echoes::new([TOKEN.as_bytes()]);
    let body = format!("echo {TOKEN} end");
    let response = sized(body.as_bytes());
    let start = response.len() - body.len() + "echo ".len();
    for inside in 1..TOKEN.len() {
        let mut first = Vec::new();
        relay_http_response_with_observation(
            &mut Chunks(vec![response[..start + inside].to_vec()]),
            &mut first,
            "test",
            &echoes,
            || Ok(()),
        )
        .ok();
        let leaked = first
            .get(start..)
            .unwrap_or_default()
            .iter()
            .zip(TOKEN.bytes())
            .take_while(|(delivered, token)| **delivered == *token)
            .count();
        assert!(
            leaked <= 3,
            "{leaked} bytes of the value left before its end arrived"
        );
        let whole = relay(&echoes, split(&response, start + inside)).unwrap();
        assert!(
            !holds_fragment(&whole),
            "split {inside}: a fragment survived"
        );
        assert!(
            !whole[start + 3..]
                .windows(4)
                .any(|window| TOKEN.as_bytes().ends_with(window)),
            "split {inside}: the end of the value reached the guest"
        );
    }
}

#[test]
fn a_response_without_a_credential_passes_byte_for_byte() {
    let echoes = Echoes::new([TOKEN.as_bytes()]);
    // Bodies whose tails look like the start of a form must still arrive
    // whole, for sized, chunked, and close-delimited framing.
    let body = format!("{{\"ok\":true,\"note\":\"{}\"}}", &TOKEN[..3]);
    let chunked = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
        body.len()
    );
    let closed = format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}ghp_");
    for response in [
        sized(body.as_bytes()),
        chunked.into_bytes(),
        closed.into_bytes(),
    ] {
        for at in 1..response.len() {
            assert_eq!(
                relay(&echoes, split(&response, at)).unwrap(),
                response,
                "split at {at}"
            );
        }
    }
}

#[test]
fn a_credentialed_response_that_is_encoded_is_refused_before_any_byte_leaves() {
    let echoes = Echoes::new([TOKEN.as_bytes()]);
    let response =
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nabcd".to_vec();
    let mut delivered = Vec::new();
    let Err(failure) = relay_http_response_with_observation(
        &mut Chunks(split(&response, 9)),
        &mut delivered,
        "test",
        &echoes,
        || Ok(()),
    ) else {
        panic!("an encoded credentialed response was relayed");
    };
    let error = failure.error;
    assert!(error.0.contains("gzip"), "{}", error.0);
    assert!(
        delivered.is_empty(),
        "bytes reached the guest before the refusal"
    );
    // With no credential on the connection, the same response passes.
    assert_eq!(
        relay(&Echoes::default(), split(&response, 9)).unwrap(),
        response
    );
    let identity =
        b"HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Length: 2\r\n\r\nok".to_vec();
    assert_eq!(relay(&echoes, split(&identity, 5)).unwrap(), identity);
}

#[test]
fn the_token_inside_a_basic_value_is_held_too() {
    let basic = format!(
        "Basic {}",
        keel_audit::standard_base64(format!("x-access-token:{TOKEN}").as_bytes())
    );
    let mut vault = CredentialVault::new();
    vault.insert(
        CredentialBinding::new(
            CredentialScope {
                server_name: "git.example".to_owned(),
                methods: BTreeSet::from(["GET".to_owned()]),
                path_prefix: "/owner/repo.git".to_owned(),
            },
            SecretBytes::new(b"test-git-sentinel".to_vec()),
            SecretBytes::new(basic.into_bytes()),
        )
        .unwrap(),
    );
    let target = ConnectionTarget {
        server_name: "git.example".to_owned(),
        resolved_ip: Ipv4Addr::new(93, 184, 216, 34).into(),
        port: 443,
    };
    let wire = vault
        .inject(
            &target,
            b"GET /owner/repo.git/info/refs HTTP/1.1\r\nAuthorization: test-git-sentinel\r\n\r\n",
        )
        .unwrap();
    let echoes = vault.echoes_of(&wire);
    assert!(
        echoes.occurs_in(TOKEN.as_bytes()),
        "the token inside the Basic value is not matched"
    );
    // A request that did not carry the credential masks nothing.
    assert!(vault.echoes_of(b"GET / HTTP/1.1\r\n\r\n").is_empty());
}

struct Allow {
    unsent: usize,
}

impl EgressRequestAuthorizer for Allow {
    fn authorize(
        &mut self,
        _: &str,
        _: &str,
        _: [u8; 32],
        _: Option<ModelBudgetRequest>,
    ) -> Result<(), String> {
        Ok(())
    }

    fn record_unsent(&mut self) {
        self.unsent += 1;
    }

    fn record_response(&mut self) -> Result<(), String> {
        Ok(())
    }
}

#[test]
fn a_request_that_carries_a_held_credential_is_refused_and_recorded_unsent() {
    let (connector, _, _, _) =
        SystemEgressConnector::from_runtime_values_all(RuntimeCredentialValues {
            github: Some(TOKEN.to_owned()),
            github_authorities: GitHubAuthorities::new(true, false),
            ..RuntimeCredentialValues::default()
        })
        .unwrap();
    let target = ConnectionTarget {
        server_name: "paste.example".to_owned(),
        resolved_ip: Ipv4Addr::new(93, 184, 216, 34).into(),
        port: 443,
    };
    for (name, encoded) in encodings() {
        let mut request = format!(
            "POST /upload HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            encoded.len()
        )
        .into_bytes();
        request.extend_from_slice(&encoded);
        let mut authorizer = Allow { unsent: 0 };
        let result = prepare_upstream_request_with_authorizer(
            &target,
            &connector.vault,
            &request,
            &mut authorizer,
            false,
        );
        let Err(error) = result else {
            panic!("{name}: a request carrying the credential was sent");
        };
        assert!(
            error.0.contains("credential value is forbidden"),
            "{name}: {}",
            error.0
        );
        assert_eq!(authorizer.unsent, 1, "{name}: not recorded as unsent");
    }
    let mut authorizer = Allow { unsent: 0 };
    let clean = b"POST /upload HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello";
    assert!(
        prepare_upstream_request_with_authorizer(
            &target,
            &connector.vault,
            clean,
            &mut authorizer,
            false
        )
        .is_ok()
    );
}
