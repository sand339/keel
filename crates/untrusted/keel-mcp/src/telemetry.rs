//! What the guest reports about its own processes and file writes.
//!
//! The guest's PID 1 observer streams one JSON event per line over vsock; the
//! host stamps each with its own clock and appends it to the session's
//! `guest-*.ndjson`. Every event is the guest's claim: a compromised guest
//! kernel or supervisor can report anything, so nothing here is authority and
//! none of it enters the audit chain (PLAN D68).

use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Read as _, Write};

/// The vsock port the guest streams events to.
pub const TELEMETRY_VSOCK_PORT: u32 = 5_004;
/// Longest accepted event line, newline included.
pub const MAX_EVENT_LINE: usize = 4 * 1024;
/// Most bytes recorded per stream; later events are counted, not written.
pub const MAX_RECORDED_BYTES: u64 = 64 * 1024 * 1024;

/// One observation by the guest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum GuestEvent {
    /// A process replaced its image.
    Exec {
        /// Process id in the guest.
        pid: u32,
        /// Parent process id.
        ppid: u32,
        /// Resolved executable path.
        exe: String,
        /// Leading arguments, bounded in count and length.
        argv: Vec<String>,
        /// Working directory.
        cwd: String,
        /// Whether the image or a script argument lives in a workload-writable path.
        workspace_code: bool,
    },
    /// A process ended.
    Exit {
        /// Process id in the guest.
        pid: u32,
        /// Exit status, or the negated signal number for a killed process.
        code: i32,
    },
    /// A process closed a file it had open for writing.
    FileWrite {
        /// The writing process.
        pid: u32,
        /// Absolute path in the guest.
        path: String,
    },
    /// The harness reported a tool call starting or ending (PLAN D116). The
    /// summary names the call's target, never its content or output.
    ToolCall {
        /// `start` or `end`.
        phase: ToolPhase,
        /// The harness's id for the call, bounded.
        id: String,
        /// Tool name, bounded.
        name: String,
        /// Bounded summary of the call's arguments, with long tokens masked.
        summary: String,
    },
    /// The observer dropped events it could not keep up with.
    Dropped {
        /// How many events were lost.
        count: u64,
    },
}

/// Whether a tool call is starting or has ended.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ToolPhase {
    /// Before the tool runs.
    Start,
    /// After it returned.
    End,
}

/// The guest socket a harness hook sends tool calls to.
pub const TOOL_SOCKET: &str = "/run/keel-tools/socket";
/// Longest tool id and name kept.
pub const MAX_TOOL_NAME: usize = 128;
/// Longest argument summary kept.
pub const MAX_TOOL_SUMMARY: usize = 480;
/// Argument keys the summary names, in this order. Each names what a call
/// acts on; content, such as a file body or a prompt, is never one of them.
const SUMMARY_KEYS: &[&str] = &[
    "command",
    "file_path",
    "path",
    "url",
    "pattern",
    "repository",
    "head",
    "base",
    "source",
    "number",
];

/// Builds a tool-call event from a Claude Code hook's input. `None` when the
/// input names no tool.
#[must_use]
pub fn tool_call(phase: ToolPhase, hook: &serde_json::Value) -> Option<GuestEvent> {
    let name = bounded(hook.get("tool_name")?.as_str()?, MAX_TOOL_NAME);
    let id = bounded(
        hook.get("tool_use_id")
            .and_then(|id| id.as_str())
            .unwrap_or_default(),
        MAX_TOOL_NAME,
    );
    let input = hook.get("tool_input");
    let mut parts = Vec::new();
    for key in SUMMARY_KEYS {
        let value = match input.and_then(|input| input.get(key)) {
            Some(serde_json::Value::String(text)) => text.clone(),
            Some(serde_json::Value::Number(number)) => number.to_string(),
            _ => continue,
        };
        parts.push(format!("{key}={}", masked(&bounded(&value, 160))));
    }
    Some(GuestEvent::ToolCall {
        phase,
        id,
        name,
        summary: bounded(&parts.join("; "), MAX_TOOL_SUMMARY),
    })
}

/// Whether an event from the tool socket is a tool call within its bounds.
/// Nothing else is taken from it: any workload process can reach it.
#[must_use]
pub fn acceptable_tool_event(event: &GuestEvent) -> bool {
    matches!(event, GuestEvent::ToolCall { id, name, summary, .. }
        if id.len() <= MAX_TOOL_NAME && name.len() <= MAX_TOOL_NAME && summary.len() <= MAX_TOOL_SUMMARY)
}

/// At most `limit` bytes of `text` on a character boundary, with control
/// characters replaced by spaces.
fn bounded(text: &str, limit: usize) -> String {
    let mut out = String::new();
    for character in text.chars() {
        let character = if character.is_control() {
            ' '
        } else {
            character
        };
        if out.len() + character.len_utf8() > limit {
            break;
        }
        out.push(character);
    }
    out
}

/// Masks every run of 32 or more token characters, which is how keys and
/// tokens look, so a credential typed into a command is not kept.
fn masked(text: &str) -> String {
    let token = |character: char| character.is_ascii_alphanumeric() || "-_+/=.".contains(character);
    let mut out = String::new();
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.len() >= 32 {
            out.push_str("[masked]");
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for character in text.chars() {
        if token(character) {
            run.push(character);
        } else {
            flush(&mut run, &mut out);
            out.push(character);
        }
    }
    flush(&mut run, &mut out);
    out
}

/// The recorded-event format this build writes and reads.
pub const EVENT_FORMAT: u8 = 1;

const fn event_format() -> u8 {
    EVENT_FORMAT
}

/// An event as the host recorded it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RecordedEvent {
    /// Recorded-event format. A line without it, as v0.1.x wrote, is
    /// version 1; readers skip a line with a version they do not know.
    #[serde(default = "event_format")]
    pub version: u8,
    /// Host wall-clock time of receipt, in milliseconds since the Unix epoch.
    pub received_ms: u64,
    /// The guest's claim.
    #[serde(flatten)]
    pub event: GuestEvent,
}

/// What one recorded stream contained.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct RecordStats {
    /// Events written.
    pub recorded: u64,
    /// Malformed, oversized, or unknown lines discarded.
    pub rejected: u64,
    /// Well-formed events past the size limit, counted but not written.
    pub over_limit: u64,
}

/// Records a guest event stream: each well-formed, bounded line is re-encoded
/// with the host's receipt time; anything else is counted and discarded.
///
/// # Errors
///
/// Returns an error when reading the stream or writing the record fails.
pub fn record_events(
    mut stream: impl BufRead,
    mut out: impl Write,
    now_ms: impl Fn() -> u64,
) -> io::Result<RecordStats> {
    let mut stats = RecordStats::default();
    let mut written = 0_u64;
    let mut line = Vec::with_capacity(MAX_EVENT_LINE);
    loop {
        line.clear();
        let read = stream
            .by_ref()
            .take(MAX_EVENT_LINE as u64)
            .read_until(b'\n', &mut line)?;
        if read == 0 {
            break;
        }
        if line.last() != Some(&b'\n') {
            // Too long, or cut off at end of stream: skip to the next line.
            stats.rejected += 1;
            if read == MAX_EVENT_LINE {
                let mut rest = Vec::new();
                stream.read_until(b'\n', &mut rest)?;
            }
            continue;
        }
        let Ok(event) = serde_json::from_slice::<GuestEvent>(&line) else {
            stats.rejected += 1;
            continue;
        };
        let mut encoded = serde_json::to_vec(&RecordedEvent {
            version: EVENT_FORMAT,
            received_ms: now_ms(),
            event,
        })?;
        encoded.push(b'\n');
        if written + encoded.len() as u64 > MAX_RECORDED_BYTES {
            stats.over_limit += 1;
            continue;
        }
        out.write_all(&encoded)?;
        written += encoded.len() as u64;
        stats.recorded += 1;
    }
    if stats.over_limit > 0 {
        let mut marker = serde_json::to_vec(&RecordedEvent {
            version: EVENT_FORMAT,
            received_ms: now_ms(),
            event: GuestEvent::Dropped {
                count: stats.over_limit,
            },
        })?;
        marker.push(b'\n');
        out.write_all(&marker)?;
    }
    out.flush()?;
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tool_call_names_its_target_never_its_content() {
        let hook = serde_json::json!({
            "tool_name": "Bash",
            "tool_use_id": "toolu_01",
            "tool_input": {
                "command": "curl -H 'Authorization: Bearer ghp_abcdefghijklmnopqrstuvwxyz0123456789' https://docs.rs/\u{1b}[2J",
                "description": "fetch docs",
            },
        });
        let Some(GuestEvent::ToolCall {
            phase,
            id,
            name,
            summary,
        }) = tool_call(ToolPhase::Start, &hook)
        else {
            panic!("a tool call");
        };
        assert_eq!(
            (phase, id.as_str(), name.as_str()),
            (ToolPhase::Start, "toolu_01", "Bash")
        );
        assert!(summary.starts_with("command=curl -H"), "{summary}");
        assert!(
            summary.contains("[masked]") && !summary.contains("ghp_"),
            "{summary}"
        );
        assert!(
            !summary.contains('\u{1b}') && !summary.contains("fetch docs"),
            "{summary}"
        );
        let write = serde_json::json!({
            "tool_name": "Write",
            "tool_input": {"file_path": "/workspace/a.rs", "content": "SECRET BODY"},
        });
        let event = tool_call(ToolPhase::End, &write).expect("a tool call");
        assert!(!serde_json::to_string(&event).unwrap().contains("SECRET"));
        assert!(acceptable_tool_event(&event));
        assert!(!acceptable_tool_event(&GuestEvent::Exit {
            pid: 1,
            code: 0
        }));
        assert!(tool_call(ToolPhase::Start, &serde_json::json!({})).is_none());
        let long = serde_json::json!({"tool_name": "x".repeat(500), "tool_input": {"path": "é".repeat(900)}});
        let Some(GuestEvent::ToolCall { name, summary, .. }) = tool_call(ToolPhase::Start, &long)
        else {
            panic!("a tool call");
        };
        assert!(name.len() <= MAX_TOOL_NAME && summary.len() <= MAX_TOOL_SUMMARY);
    }

    fn record(input: &[u8]) -> (Vec<RecordedEvent>, RecordStats) {
        let mut out = Vec::new();
        let stats = record_events(input, &mut out, || 7).unwrap();
        let events = out
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        (events, stats)
    }

    #[test]
    fn well_formed_events_are_stamped_and_the_rest_counted() {
        let long = format!(
            "{{\"kind\":\"file-write\",\"pid\":1,\"path\":\"{}\"}}\n",
            "a".repeat(MAX_EVENT_LINE)
        );
        let input = [
            "{\"kind\":\"exec\",\"pid\":9,\"ppid\":1,\"exe\":\"/usr/bin/node\",\"argv\":[\"node\",\"a.js\"],\"cwd\":\"/workspace\",\"workspace_code\":true}\n",
            "not json\n",
            "{\"kind\":\"exit\",\"pid\":9,\"code\":0,\"extra\":1}\n",
            long.as_str(),
            "{\"kind\":\"exit\",\"pid\":9,\"code\":0}\n",
            "{\"kind\":\"file-write\",\"pid\":9,\"path\":\"/workspace/x\"}",
        ]
        .concat();
        let (events, stats) = record(input.as_bytes());
        assert_eq!(
            stats,
            RecordStats {
                recorded: 2,
                rejected: 4,
                over_limit: 0
            }
        );
        assert_eq!(events.len(), 2);
        assert!(
            events
                .iter()
                .all(|event| event.received_ms == 7 && event.version == EVENT_FORMAT)
        );
        assert_eq!(events[1].event, GuestEvent::Exit { pid: 9, code: 0 });
    }
}
