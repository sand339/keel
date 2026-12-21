//! A session's audit chains as one self-contained HTML page
//! (`keel report --html`, PLAN D127).
//!
//! The page is a view for reading. It loads nothing: it has no script, and
//! its content security policy forbids scripts, external styles, images, and
//! fonts, so a page opened from disk makes no request. Every value taken from
//! a chain is escaped, because the guest influences many of them, such as the
//! process chain behind a request. A chain that fails authentication is
//! refused, not drawn. The chain stays the record: the page is plain HTML that
//! anyone holding it can edit, and its footer says how to check the chain.

use crate::{CliError, export::audit_chains, session_directory, validate_session_id};
use keel_audit::{AuditRecord, RunKey, read_verified_prefix};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
};

/// Builds one page for every chain of the given sessions.
///
/// A chain that fails authentication is not drawn. The page names it, and its
/// session is left out of the prompt rate, so one old or damaged chain does not
/// hide every other session on the page.
///
/// # Errors
///
/// Returns an error when a session name is invalid, a session directory
/// cannot be read, or no chain of any named session can be drawn.
pub fn html_report(sessions: &[String], generated_ms: u64) -> Result<String, CliError> {
    let mut body = String::new();
    let mut number = 0;
    let mut rate = PromptRate::default();
    let mut left_out: Vec<String> = Vec::new();
    for session in sessions {
        validate_session_id(session)?;
        let directory = session_directory(session)?;
        let chains = audit_chains(&directory)?;
        if chains.is_empty() {
            left_out.push(format!(
                "{} holds no authenticated audit chain",
                directory.display()
            ));
            rate.unsealed.insert(session.clone());
        }
        for chain in chains {
            let (key_hex, records, status) = match verified(&chain) {
                Ok(verified) => verified,
                Err(error) => {
                    left_out.push(error.to_string());
                    rate.unsealed.insert(session.clone());
                    continue;
                }
            };
            let name = chain
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            number += 1;
            rate.add(session, status.sealed, &records);
            body.push_str(&render_chain(
                session,
                &Chain {
                    number,
                    name: &name,
                    key: key_hex.trim(),
                    sealed: status.sealed,
                    truncated: status.truncated,
                },
                &records,
            ));
        }
    }
    if number == 0 {
        return Err(CliError::new(
            left_out
                .into_iter()
                .next()
                .unwrap_or_else(|| "no session was named".to_owned()),
        ));
    }
    let (answers, sealed, skipped) = crate::approval_answers(sessions)?;
    not_drawn(&mut body, &left_out);
    prompt_rate(&mut body, &rate, &answers);
    policy(&mut body, sessions, &answers, sealed, skipped);
    Ok(page(&body, generated_ms))
}

/// A chain's key and its authenticated records, or why it cannot be drawn.
fn verified(
    chain: &std::path::Path,
) -> Result<(String, Vec<AuditRecord>, keel_audit::VerificationStatus), CliError> {
    let key_path = chain.with_extension("key");
    let key_hex = fs::read_to_string(&key_path)
        .map_err(|error| CliError::new(format!("cannot read {}: {error}", key_path.display())))?;
    let key = RunKey::from_hex(&key_hex)
        .map_err(|error| CliError::new(format!("{}: {error}", key_path.display())))?;
    let (records, status) = read_verified_prefix(chain, &key)
        .map_err(|error| CliError::new(format!("{}: {error}", chain.display())))?;
    Ok((key_hex, records, status))
}

/// How many chains that failed authentication the page names one by one.
const NOT_DRAWN_SHOWN: usize = 5;

/// The chains the page refused to draw, and why.
fn not_drawn(html: &mut String, left_out: &[String]) {
    if left_out.is_empty() {
        return;
    }
    html.push_str("<article class=\"chain\">");
    section_open(html, "not-drawn", "Not drawn");
    let _ = write!(
        html,
        "<p class=\"lede\">{} {} not drawn because {} not authenticate. The page shows \
         nothing from {}, and the prompt rate leaves out {}.</p><ul class=\"findings\">",
        left_out.len(),
        plural(left_out.len(), "chain was", "chains were"),
        plural(left_out.len(), "it does", "they do"),
        plural(left_out.len(), "it", "them"),
        plural(left_out.len(), "its session", "their sessions"),
    );
    // Old builds leave many chains of one kind, so the first few stand for the
    // rest and the count says how many more there are.
    for reason in left_out.iter().take(NOT_DRAWN_SHOWN) {
        policy_finding(
            html,
            "critical",
            "deny",
            "Not authenticated",
            &shown(reason),
            "",
        );
    }
    html.push_str("</ul>");
    if left_out.len() > NOT_DRAWN_SHOWN {
        let _ = write!(
            html,
            "<p class=\"lede\">And {} more. <code>keel audit verify</code> names the reason for \
             each.</p>",
            left_out.len() - NOT_DRAWN_SHOWN
        );
    }
    html.push_str("</div></section></article>");
}

/// What the page says about a chain beyond its records.
pub struct Chain<'a> {
    /// Position of the chain on the page, from 1, used in its anchors.
    pub number: usize,
    /// File name of the chain, without its directory.
    pub name: &'a str,
    /// Hexadecimal verification key the chain was checked against.
    pub key: &'a str,
    /// Whether a valid seal ended the chain.
    pub sealed: bool,
    /// Whether the chain ends in a partial record.
    pub truncated: bool,
}

/// Escapes text for HTML element content and quoted attribute values.
#[must_use]
pub fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// Milliseconds since the Unix epoch as a UTC date and time.
#[must_use]
pub fn utc(milliseconds: u64) -> String {
    let seconds = milliseconds / 1000;
    let days = i64::try_from(seconds / 86_400).unwrap_or(i64::MAX / 2);
    let rest = seconds % 86_400;
    // Days to a civil date, after Howard Hinnant's `civil_from_days`.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// Time since the chain's first record, as `+M:SS`.
fn offset(milliseconds: u64, start: u64) -> String {
    let seconds = milliseconds.saturating_sub(start) / 1000;
    format!("+{}:{:02}", seconds / 60, seconds % 60)
}

/// A length of time in words, such as `2 min 14 s`.
fn duration(milliseconds: u64) -> String {
    let seconds = milliseconds / 1000;
    match (seconds / 3600, seconds % 3600 / 60, seconds % 60) {
        (0, 0, seconds) => format!("{seconds} s"),
        (0, minutes, seconds) => format!("{minutes} min {seconds} s"),
        (hours, minutes, _) => format!("{hours} h {minutes} min"),
    }
}

/// A count with thousands separated by commas.
fn grouped(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// `one` or `many`, by count.
fn plural<'a>(count: usize, one: &'a str, many: &'a str) -> &'a str {
    if count == 1 { one } else { many }
}

/// A kebab-case name as a label: `backend-group` reads `Backend group`.
fn label(name: &str) -> String {
    let spaced = name.replace('-', " ");
    let mut characters = spaced.chars();
    characters.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(characters).collect()
    })
}

/// An icon from the page's sprite.
fn icon(name: &str) -> String {
    format!("<svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-{name}\"/></svg>")
}

/// A field that holds a JSON array of strings, as its strings.
fn list(fields: &BTreeMap<String, String>, name: &str) -> Vec<String> {
    fields
        .get(name)
        .and_then(|value| serde_json::from_str::<Vec<String>>(value).ok())
        .unwrap_or_default()
}

fn field<'r>(record: &'r AuditRecord, name: &str) -> &'r str {
    record.payload.fields.get(name).map_or("", String::as_str)
}

/// Strings as escaped chips, or a muted word when there are none.
fn chips(values: &[String]) -> String {
    if values.is_empty() {
        return "<span class=\"none\">none</span>".to_owned();
    }
    let items: Vec<String> = values
        .iter()
        .map(|value| format!("<span class=\"chip\">{}</span>", escape(value)))
        .collect();
    format!("<span class=\"chips\">{}</span>", items.join(""))
}

/// Strings as escaped `<code>` items, or a muted word when there are none.
fn codes(values: &[String]) -> String {
    if values.is_empty() {
        return "<span class=\"none\">none</span>".to_owned();
    }
    values
        .iter()
        .map(|value| format!("<code>{}</code>", escape(value)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Where an action went: the host the gate named, the recorded target, or the
/// start of the target's hash when the run recorded only that.
fn destination(fields: &BTreeMap<String, String>) -> String {
    if let Some(host) = fields.get("gate_host") {
        return format!("<code>{}</code>", escape(host));
    }
    if let Some(target) = fields.get("target") {
        return format!("<code>{}</code>", escape(target));
    }
    fields.get("target_hash").map_or_else(
        || "<span class=\"none\">unrecorded</span>".to_owned(),
        |hash| {
            format!(
                "<span class=\"none\" title=\"Only the target's hash is recorded. Run with \
                 --record-targets to record targets.\">hash {}</span>",
                escape(&hash.chars().take(12).collect::<String>())
            )
        },
    )
}

/// A gate decision as its words and its tone.
fn decision(fields: &BTreeMap<String, String>) -> (&'static str, &'static str, &'static str) {
    match fields.get("gate_decision").map(String::as_str) {
        Some("approve") => ("Approved once", "good", "ok"),
        Some("approve-grant") => ("Approved with a grant", "good", "ok"),
        Some("deny") => ("Denied", "critical", "deny"),
        _ => ("Undecided", "muted", "pending"),
    }
}

fn outcome(fields: &BTreeMap<String, String>) -> String {
    let value = fields.get("outcome").map_or("unknown", String::as_str);
    let tone = match value {
        "executed" | "settled-actual" => "good",
        "denied" => "critical",
        _ => "muted",
    };
    format!("<span class=\"tag tone-{tone}\">{}</span>", escape(value))
}

fn waited(fields: &BTreeMap<String, String>) -> Option<String> {
    fields
        .get("gate_time_ms")
        .and_then(|value| value.parse::<u64>().ok())
        .map(|milliseconds| format!("{}.{} s", milliseconds / 1000, milliseconds % 1000 / 100))
}

fn text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "<span class=\"none\">none</span>".to_owned(),
        Some(Value::String(text)) if text.is_empty() => {
            "<span class=\"none\">none</span>".to_owned()
        }
        Some(Value::String(text)) => format!("<code>{}</code>", escape(text)),
        Some(Value::Array(items)) => codes(
            &items
                .iter()
                .map(|item| {
                    item.as_str()
                        .map_or_else(|| item.to_string(), str::to_owned)
                })
                .collect::<Vec<_>>(),
        ),
        Some(other) => format!("<code>{}</code>", escape(&other.to_string())),
    }
}

fn plain(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::Null => None,
        Value::String(text) if text.is_empty() => None,
        Value::String(text) => Some(text.clone()),
        other => Some(other.to_string()),
    }
}

/// Where a provenance change came from, read from its JSON source.
fn source(raw: &str) -> String {
    let Ok(value) = serde_json::from_str::<Value>(raw) else {
        return format!("<code>{}</code>", escape(raw));
    };
    let get = |name: &str| value.get(name).and_then(Value::as_str).unwrap_or("");
    let place = format!("{}{}", get("host"), get("path"));
    if place.is_empty() {
        format!("<code>{}</code>", escape(raw))
    } else {
        format!(
            "<code>{}</code> <span class=\"none\">{}</span>",
            escape(&place),
            escape(get("kind"))
        )
    }
}

/// A chain's records sorted into what the page shows.
struct Run<'r> {
    id: String,
    record_count: usize,
    start: u64,
    end: u64,
    /// The last record of each action, which holds its outcome.
    finals: Vec<(u64, &'r AuditRecord)>,
    /// The gate record of each action that stopped for a person.
    prompts: Vec<&'r AuditRecord>,
    /// Actions denied without a prompt.
    refused: Vec<&'r AuditRecord>,
    provenance: Vec<&'r AuditRecord>,
    boundaries: Vec<(String, String)>,
    teardown: Option<&'r AuditRecord>,
    manifest: Option<Value>,
    manifest_hash: Option<String>,
    tokens: u64,
}

impl<'r> Run<'r> {
    fn new(session: &str, records: &'r [AuditRecord]) -> Self {
        let mut actions: BTreeMap<u64, Vec<&AuditRecord>> = BTreeMap::new();
        let mut run = Run {
            record_count: records.len(),
            id: records
                .first()
                .map_or_else(|| session.to_owned(), |record| record.run_id.clone()),
            start: records
                .first()
                .map_or(0, |record| record.payload.timestamp_ms),
            end: records
                .last()
                .map_or(0, |record| record.payload.timestamp_ms),
            finals: Vec::new(),
            prompts: Vec::new(),
            refused: Vec::new(),
            provenance: Vec::new(),
            boundaries: Vec::new(),
            teardown: None,
            manifest: None,
            manifest_hash: None,
            tokens: 0,
        };
        for record in records {
            let fields = &record.payload.fields;
            match record.payload.event.as_str() {
                "kernel.action" => actions
                    .entry(record.payload.action_id.unwrap_or(record.seq))
                    .or_default()
                    .push(record),
                "kernel.provenance" => run.provenance.push(record),
                "kernel.run-teardown" => run.teardown = Some(record),
                "kernel.run-admitted" => {
                    run.manifest = fields
                        .get("manifest")
                        .and_then(|manifest| serde_json::from_str(manifest).ok());
                    run.manifest_hash = fields.get("manifest_sha256").cloned();
                }
                "kernel.enforcement-state" if run.boundaries.is_empty() => {
                    run.boundaries = fields
                        .iter()
                        .filter_map(|(name, value)| {
                            name.strip_prefix("boundary.")
                                .map(|name| (name.to_owned(), value.clone()))
                        })
                        .collect();
                }
                "kernel.model-reservation" => {
                    run.tokens += fields
                        .get("actual_tokens")
                        .and_then(|value| value.parse::<u64>().ok())
                        .unwrap_or(0);
                }
                _ => {}
            }
        }
        for (id, records) in &actions {
            let Some(last) = records.last() else { continue };
            run.finals.push((*id, last));
            let gate = records
                .iter()
                .rev()
                .find(|record| record.payload.fields.contains_key("gate_decision"));
            let prompted = gate.is_some_and(|gate| field(gate, "prompt_presented") == "true");
            if let (Some(gate), true) = (gate, prompted) {
                run.prompts.push(gate);
            } else if field(last, "outcome") == "denied" {
                run.refused.push(last);
            }
        }
        run
    }

    fn pointer(&self, path: &str) -> Option<&Value> {
        self.manifest
            .as_ref()
            .and_then(|manifest| manifest.pointer(path))
    }

    fn approved(&self) -> usize {
        self.prompts
            .iter()
            .filter(|record| field(record, "gate_decision").starts_with("approve"))
            .count()
    }

    fn executed(&self) -> usize {
        self.finals
            .iter()
            .filter(|(_, record)| field(record, "outcome") == "executed")
            .count()
    }
}

/// One chain: a masthead, then its sections in reading order.
#[must_use]
pub fn render_chain(session: &str, chain: &Chain<'_>, records: &[AuditRecord]) -> String {
    let run = Run::new(session, records);
    let anchor = |name: &str| format!("c{}-{name}", chain.number);
    let mut html = String::from("<article class=\"chain\">");
    masthead(&mut html, &run, chain, &anchor);
    summary(&mut html, &run, &anchor("summary"));
    prompts(&mut html, &run, &anchor("prompts"));
    refused(&mut html, &run, &anchor("refused"));
    boundaries(&mut html, &run, &anchor("boundaries"));
    actions(&mut html, &run, &anchor("actions"));
    provenance(&mut html, &run, &anchor("provenance"));
    admission(&mut html, &run, &anchor("admission"));
    teardown(&mut html, &run, &anchor("teardown"));
    verify(&mut html, chain, &anchor("verify"));
    html.push_str("</article>");
    html
}

fn section_open(html: &mut String, id: &str, title: &str) {
    let _ = write!(
        html,
        "<section class=\"section\" id=\"{id}\" aria-labelledby=\"{id}-h\"><h2 id=\"{id}-h\">\
         {title}</h2><div class=\"content\">"
    );
}

/// What ran and in what, in words: `Claude Code` in `a microVM`.
fn subject(run: &Run<'_>) -> (String, Option<String>) {
    let harness = match plain(run.pointer("/run/harness")).as_deref() {
        Some("claude") => "Claude Code".to_owned(),
        Some("v8") => "A V8 script".to_owned(),
        Some(other) => other.to_owned(),
        None => "An agent".to_owned(),
    };
    let isolation =
        plain(run.pointer("/run/isolation")).map(|isolation| match isolation.as_str() {
            "vm" | "vm-v8" => "a microVM".to_owned(),
            "v8-sandboxed" => "a host V8 sandbox".to_owned(),
            other => other.to_owned(),
        });
    (harness, isolation)
}

fn masthead(html: &mut String, run: &Run<'_>, chain: &Chain<'_>, anchor: &dyn Fn(&str) -> String) {
    let (harness, isolation) = subject(run);
    let workspace = plain(run.pointer("/workspace/root"));
    let title = workspace
        .as_deref()
        .and_then(|root| root.rsplit('/').find(|part| !part.is_empty()))
        .map_or_else(|| run.id.clone(), str::to_owned);
    let build = plain(run.pointer("/keel_build"))
        .map_or_else(String::new, |build| format!("Keel {}", escape(&build)));
    let _ = write!(
        html,
        "<header class=\"masthead\"><p class=\"brand\"><strong>Keel</strong> session report</p>\
         <p class=\"engine\">{build}</p><div class=\"subject\"><p class=\"publisher\">{}{} /</p>\
         <h1 class=\"artifact\">{}</h1><p class=\"revision\">Run <code>{}</code>, started {}, \
         ran {}</p></div><dl class=\"fields\">",
        escape(&harness),
        isolation.map_or_else(String::new, |isolation| format!(
            " in {}",
            escape(&isolation)
        )),
        escape(&title),
        escape(&run.id),
        escape(&utc(run.start)),
        duration(run.end.saturating_sub(run.start)),
    );
    let (tone, glyph, state) = if chain.sealed {
        ("good", "ok", "Authenticated and sealed")
    } else {
        ("warning", "pending", "Authenticated, not sealed")
    };
    let _ = write!(
        html,
        "<div class=\"tone-{tone}\"><dt>Audit chain</dt><dd class=\"state\">{}{state}<span \
         class=\"sub\">{} records verified{}</span></dd></div>",
        icon(glyph),
        run.record_count,
        if chain.truncated {
            ", partial last record left out"
        } else {
            ""
        },
    );
    let model = plain(run.pointer("/model/model")).unwrap_or_else(|| "harness default".to_owned());
    let provider = plain(run.pointer("/model/provider"));
    let _ = write!(
        html,
        "<div><dt>Model</dt><dd><code>{}</code><span class=\"sub\">{}{} tokens used</span></dd>\
         </div>",
        escape(&model),
        provider.map_or_else(String::new, |provider| format!("{}, ", escape(&provider))),
        grouped(run.tokens),
    );
    let hosts: Vec<String> = run
        .pointer("/authority/egress_hosts")
        .and_then(Value::as_array)
        .map(|hosts| {
            hosts
                .iter()
                .filter_map(|host| host.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let _ = write!(
        html,
        "<div><dt>Admitted hosts</dt><dd>{} {}<span class=\"sub wrap\">{}</span></dd></div>",
        hosts.len(),
        plural(hosts.len(), "host", "hosts"),
        escape(&hosts.join(", ")),
    );
    let head = plain(run.pointer("/workspace/head")).unwrap_or_else(|| "absent".to_owned());
    let _ = write!(
        html,
        "<div><dt>Workspace HEAD</dt><dd><code title=\"{}\">{}</code><span class=\"sub wrap\">{}\
         </span></dd></div></dl><nav class=\"toc\" aria-label=\"Sections\">",
        escape(&head),
        escape(&head.chars().take(12).collect::<String>()),
        escape(workspace.as_deref().unwrap_or("")),
    );
    for (name, label) in [
        ("summary", "Summary"),
        ("prompts", "Prompts"),
        ("refused", "Refused"),
        ("boundaries", "Boundaries"),
        ("actions", "Actions"),
        ("admission", "Admission"),
        ("teardown", "Teardown"),
        ("verify", "Verify"),
    ] {
        let _ = write!(html, "<a href=\"#{}\">{label}</a>", anchor(name));
    }
    html.push_str("<a href=\"#policy\">Policy</a>");
    html.push_str("</nav></header>");
}

fn summary(html: &mut String, run: &Run<'_>, id: &str) {
    section_open(html, id, "Summary");
    let approved = run.approved();
    let denied = run.prompts.len() - approved;
    let verdict = if run.prompts.is_empty() {
        "No action stopped for a person.".to_owned()
    } else {
        format!(
            "{} {} stopped for a person: {approved} approved, {denied} denied.",
            run.prompts.len(),
            plural(run.prompts.len(), "action", "actions"),
        )
    };
    let refusals = match run.refused.len() {
        0 => " Policy refused nothing without asking.".to_owned(),
        count => format!(" Policy refused {count} more without asking."),
    };
    let _ = write!(
        html,
        "<p class=\"verdict\">{verdict}{refusals}</p><ol class=\"ticket\">"
    );
    let executed = run.executed();
    let tiles = [
        (
            "good",
            "ok",
            "Executed",
            executed,
            format!("of {} recorded actions", run.finals.len()),
            "Crossed the boundary after the kernel allowed it",
        ),
        (
            "accent",
            "ok",
            "Approved",
            approved,
            format!("of {} prompts", run.prompts.len()),
            "Allowed by a decision on the trusted screen",
        ),
        (
            "critical",
            "deny",
            "Denied",
            denied,
            format!("of {} prompts", run.prompts.len()),
            "Stopped by a decision on the trusted screen",
        ),
        (
            "serious",
            "deny",
            "Refused",
            run.refused.len(),
            "with no prompt".to_owned(),
            "Stopped by policy before anyone was asked",
        ),
    ];
    for (tone, glyph, label, count, of, meaning) in tiles {
        let _ = write!(
            html,
            "<li class=\"rung tone-{tone}\"><span class=\"rung-tier\">{label}</span><p \
             class=\"rung-outcome\">{}{count}</p><p class=\"rung-count\">{of}</p><p \
             class=\"rung-meaning\">{meaning}</p></li>",
            icon(glyph),
        );
    }
    html.push_str("</ol></div></section>");
}

fn origin(record: &AuditRecord) -> String {
    let origin = field(record, "origin");
    if origin.is_empty() {
        String::new()
    } else {
        format!(
            "<details class=\"rule\"><summary>Requested by</summary><code class=\"cel\">{}</code>\
             </details>",
            escape(origin)
        )
    }
}

fn prompts(html: &mut String, run: &Run<'_>, id: &str) {
    section_open(html, id, "Prompts");
    if run.prompts.is_empty() {
        html.push_str("<p class=\"lede\">No action stopped for a person.</p></div></section>");
        return;
    }
    html.push_str(
        "<p class=\"lede\">Each action here stopped and waited on the trusted screen, which the \
         guest cannot draw on. The chips give when it stopped, how long it waited, and who \
         decided.</p><ul class=\"findings\">",
    );
    for record in &run.prompts {
        let fields = &record.payload.fields;
        let (label, tone, glyph) = decision(fields);
        let mut stamps = vec![offset(record.payload.timestamp_ms, run.start)];
        stamps.extend(waited(fields).map(|waited| format!("waited {waited}")));
        let authority = field(record, "gate_authority");
        if !authority.is_empty() {
            stamps.push(authority.to_owned());
        }
        let _ = write!(
            html,
            "<li class=\"finding tone-{tone}\"><div class=\"finding-head\"><span class=\"tag\">{}\
             {label}</span>{}</div><p class=\"finding-label\">{}</p><p class=\"finding-why\">\
             Stopped by {}. The grant that admits it is {}.</p>{}</li>",
            icon(glyph),
            chips(&stamps),
            destination(fields),
            codes(&list(fields, "rules")),
            codes(&list(fields, "want")),
            origin(record),
        );
    }
    html.push_str("</ul></div></section>");
}

fn refused(html: &mut String, run: &Run<'_>, id: &str) {
    section_open(html, id, "Refused");
    if run.refused.is_empty() {
        html.push_str(
            "<p class=\"lede\">Policy refused no action without asking.</p></div></section>",
        );
        return;
    }
    html.push_str(
        "<p class=\"lede\">Policy denied these before anyone was asked. No connection was \
         made.</p><ul class=\"findings\">",
    );
    for record in &run.refused {
        let fields = &record.payload.fields;
        let stamps = [
            offset(record.payload.timestamp_ms, run.start),
            field(record, "action_class").to_owned(),
        ];
        let _ = write!(
            html,
            "<li class=\"finding tone-serious\"><div class=\"finding-head\"><span class=\"tag\">\
             {}Refused by policy</span>{}</div><p class=\"finding-label\">{}</p><p \
             class=\"finding-why\">Stopped by {}.</p>{}</li>",
            icon("deny"),
            chips(&stamps),
            destination(fields),
            codes(&list(fields, "rules")),
            origin(record),
        );
    }
    html.push_str("</ul></div></section>");
}

fn boundaries(html: &mut String, run: &Run<'_>, id: &str) {
    if run.boundaries.is_empty() {
        return;
    }
    section_open(html, id, "Boundaries");
    html.push_str(
        "<p class=\"lede\">What the kernel reported in force when the run started.</p><ul \
         class=\"gaps\">",
    );
    for (name, value) in &run.boundaries {
        let (glyph, tone, detail) = value.strip_prefix("active: ").map_or_else(
            || ("pending", "warning", value.as_str()),
            |detail| ("ok", "good", detail),
        );
        let _ = write!(
            html,
            "<li class=\"gap tone-{tone}\">{}<div>{}<code>{}</code></div></li>",
            icon(glyph),
            escape(&label(name)),
            escape(detail),
        );
    }
    html.push_str("</ul></div></section>");
}

fn actions(html: &mut String, run: &Run<'_>, id: &str) {
    section_open(html, id, "Actions");
    let _ = write!(
        html,
        "<details class=\"tensors\"><summary>Every action ({})</summary><div class=\"scroll\">\
         <table><thead><tr><th class=\"num\">Action</th><th class=\"num\">Time</th><th>Class</th>\
         <th>Destination</th><th>Outcome</th><th>Rules</th><th>Requested by</th></tr></thead>\
         <tbody>",
        run.finals.len()
    );
    for (action, record) in &run.finals {
        let fields = &record.payload.fields;
        let _ = write!(
            html,
            "<tr><td class=\"num\">{action}</td><td class=\"num\">{}</td><td>{}</td><td \
             class=\"keep\">{}</td><td>{}</td><td>{}</td><td class=\"origin\">{}</td></tr>",
            offset(record.payload.timestamp_ms, run.start),
            escape(field(record, "action_class")),
            destination(fields),
            outcome(fields),
            codes(&list(fields, "rules")),
            escape(field(record, "origin")),
        );
    }
    html.push_str("</tbody></table></div></details></div></section>");
}

fn provenance(html: &mut String, run: &Run<'_>, id: &str) {
    if run.provenance.is_empty() {
        return;
    }
    section_open(html, id, "Provenance");
    html.push_str(
        "<p class=\"lede\">Content that entered the run, with its rank and the floor before and \
         after it.</p><table><thead><tr><th class=\"num\">Time</th><th>Source</th><th \
         class=\"num\">Rank</th><th class=\"num\">Floor</th></tr></thead><tbody>",
    );
    for record in &run.provenance {
        let _ = write!(
            html,
            "<tr><td class=\"num\">{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">\
             {} to {}</td></tr>",
            offset(record.payload.timestamp_ms, run.start),
            source(field(record, "source")),
            escape(field(record, "rank")),
            escape(field(record, "floor_before")),
            escape(field(record, "floor_after")),
        );
    }
    html.push_str("</tbody></table></div></section>");
}

fn admission(html: &mut String, run: &Run<'_>, id: &str) {
    section_open(html, id, "Admission");
    if run.manifest.is_none() {
        html.push_str("<p class=\"lede\">The chain holds no admission record.</p></div></section>");
        return;
    }
    html.push_str("<p class=\"lede\">What the run was admitted with.</p><dl class=\"kv\">");
    let manifest_hash = run.manifest_hash.clone().map(Value::String);
    let rows = [
        ("Harness", text(run.pointer("/run/harness"))),
        ("Isolation", text(run.pointer("/run/isolation"))),
        ("Model provider", text(run.pointer("/model/provider"))),
        ("Model", text(run.pointer("/model/model"))),
        ("Token ceiling", text(run.pointer("/model/token_ceiling"))),
        ("Provenance", text(run.pointer("/run/provenance_mode"))),
        ("Starting floor", text(run.pointer("/run/starting_floor"))),
        (
            "Admitted hosts",
            text(run.pointer("/authority/egress_hosts")),
        ),
        ("Capabilities", text(run.pointer("/authority/capabilities"))),
        (
            "Credential scopes",
            text(run.pointer("/authority/credential_scopes")),
        ),
        (
            "Credential sources",
            text(run.pointer("/authority/credential_sources")),
        ),
        ("Prompt cap", text(run.pointer("/run/max_prompts"))),
        ("Policy", text(run.pointer("/policy_bundle"))),
        ("Workspace", text(run.pointer("/workspace/root"))),
        ("Workspace HEAD", text(run.pointer("/workspace/head"))),
        ("Admitted by", text(run.pointer("/admission/admitted_by"))),
        ("Keel build", text(run.pointer("/keel_build"))),
        ("Guest kernel", text(run.pointer("/kernel_release"))),
        ("Manifest SHA-256", text(manifest_hash.as_ref())),
    ];
    for (label, value) in rows {
        let _ = write!(html, "<dt>{label}</dt><dd>{value}</dd>");
    }
    html.push_str("</dl></div></section>");
}

fn teardown(html: &mut String, run: &Run<'_>, id: &str) {
    section_open(html, id, "Teardown");
    let Some(record) = run.teardown else {
        html.push_str("<p class=\"lede\">The chain holds no teardown record.</p></div></section>");
        return;
    };
    let ok = field(record, "ok") == "true";
    let _ = write!(
        html,
        "<p class=\"outcome tone-{}\">{}{}</p><p class=\"lede\">Stop reason: \
         <code>{}</code>.</p><ul class=\"gaps\">",
        if ok { "good" } else { "critical" },
        icon(if ok { "ok" } else { "deny" }),
        if ok {
            "Every teardown check passed."
        } else {
            "A teardown check failed."
        },
        escape(field(record, "stop_reason")),
    );
    for (name, value) in record
        .payload
        .fields
        .iter()
        .filter(|(name, _)| name.starts_with("check."))
    {
        let name = name.split('.').nth(2).unwrap_or(name);
        let (glyph, tone, detail) = value.strip_prefix("ok: ").map_or_else(
            || ("deny", "critical", value.as_str()),
            |detail| ("ok", "good", detail),
        );
        let _ = write!(
            html,
            "<li class=\"gap tone-{tone}\">{}<div>{}<code>{}</code></div></li>",
            icon(glyph),
            escape(&label(name)),
            escape(detail),
        );
    }
    html.push_str("</ul></div></section>");
}

fn verify(html: &mut String, chain: &Chain<'_>, id: &str) {
    section_open(html, id, "Verify");
    let _ = write!(
        html,
        "<p class=\"lede\">This page is a view of <code>{}</code>, checked against key \
         <code>{}…</code>. Anyone holding the file can edit it. To check the chain itself, run \
         this in the session directory:</p><code class=\"cel\">keel audit verify {} {}</code>\
         </div></section>",
        escape(chain.name),
        escape(&chain.key.chars().take(16).collect::<String>()),
        escape(chain.name),
        escape(&chain.name.replace(".ndjson", ".key")),
    );
}

/// Escaped, with control characters spelled out.
fn shown(value: &str) -> String {
    escape(&crate::visible(value))
}

/// `once` or `N times`.
fn times(count: usize) -> String {
    if count == 1 {
        "once".to_owned()
    } else {
        format!("{count} times")
    }
}

/// One finding in the policy section.
fn policy_finding(html: &mut String, tone: &str, glyph: &str, tag: &str, label: &str, why: &str) {
    let _ = write!(
        html,
        "<li class=\"finding tone-{tone}\"><div class=\"finding-head\"><span class=\"tag\">{}\
         {tag}</span></div><p class=\"finding-label\">{label}</p><p class=\"finding-why\">{why}\
         </p></li>",
        icon(glyph),
    );
}

/// The terminal commands that keep the suggestions as a policy.
fn draft_commands(html: &mut String, sessions: &[String]) {
    let names: Vec<String> = sessions.iter().map(|session| shown(session)).collect();
    let _ = write!(
        html,
        "<p class=\"subhead\">To keep the suggestions, draft a policy, review it, and accept it \
         in the terminal</p><code class=\"cel\">keel report --approvals {} --draft-policy \
         .keel/approvals.draft.json<br>keel policy show .keel/approvals.draft.json<br>keel \
         policy accept .keel/approvals.draft.json --hash HASH --output .keel/policy.json</code>\
         <p class=\"lede note\">To extend a policy you already use, add <code>--policy \
         .keel/policy.json</code> to the first command.</p>",
        names.join(" "),
    );
}

/// One set of grants in the policy section, by what the operator answered.
fn grant_finding(
    html: &mut String,
    grants: &[String],
    entry: &crate::GrantAnswers,
    suggested: &mut Vec<String>,
) {
    let names = codes(
        &grants
            .iter()
            .map(|grant| crate::visible(grant))
            .collect::<Vec<_>>(),
    );
    let sessions_seen = entry.sessions.len();
    let mut why = format!(
        "Approved {} in {sessions_seen} {}",
        times(entry.approved),
        plural(sessions_seen, "session", "sessions"),
    );
    if entry.denied > 0 {
        why = if entry.approved > 0 {
            format!(
                "Denied {}, approved {}.",
                times(entry.denied),
                times(entry.approved)
            )
        } else {
            format!("Denied {}.", times(entry.denied))
        };
        policy_finding(
            html,
            "critical",
            "deny",
            "Denied, not suggested",
            &names,
            &why,
        );
    } else if crate::worth_admitting(entry) {
        let capabilities = crate::admitting_capabilities(grants);
        let flags: Vec<String> = capabilities
            .iter()
            .map(|capability| format!("<code>--allow {}</code>", shown(capability)))
            .collect();
        why.push('.');
        if entry.below_floor > 0 {
            let _ = write!(
                why,
                " {} of those came after the agent read untrusted content, and an admitted \
                 grant needs no prompt then either.",
                entry.below_floor
            );
        }
        if capabilities.as_slice() != grants {
            let _ = write!(why, " Grants {names}.");
        }
        policy_finding(html, "good", "ok", "Suggested", &flags.join(" "), &why);
        suggested.extend(capabilities);
    } else if entry.approved > 0 {
        let _ = write!(
            why,
            ". Keel suggests it after {} sessions.",
            crate::APPROVAL_SESSIONS
        );
        policy_finding(
            html,
            "accent",
            "pending",
            "Approved, not yet suggested",
            &names,
            &why,
        );
    }
}

/// How often the named sessions stopped for a person, and why, counted from
/// the verified chains the page draws. A session counts only when every one
/// of its chains is sealed, so a running session never lowers the rate.
/// What stopped one prompt: its action class and its rules.
type Cause = (String, Vec<String>);

#[derive(Default)]
struct PromptRate {
    /// Each session's prompts, as the action class and the rules that
    /// stopped it.
    sessions: BTreeMap<String, Vec<Cause>>,
    unsealed: BTreeSet<String>,
}

impl PromptRate {
    fn add(&mut self, session: &str, sealed: bool, records: &[AuditRecord]) {
        if !sealed {
            self.unsealed.insert(session.to_owned());
        }
        let run = Run::new(session, records);
        self.sessions
            .entry(session.to_owned())
            .or_default()
            .extend(run.prompts.iter().map(|record| {
                (
                    field(record, "action_class").to_owned(),
                    list(&record.payload.fields, "rules"),
                )
            }));
    }

    /// Prompt counts of the sessions whose chains are all sealed.
    fn counts(&self) -> Vec<usize> {
        self.sessions
            .iter()
            .filter(|(session, _)| !self.unsealed.contains(*session))
            .map(|(_, prompts)| prompts.len())
            .collect()
    }

    /// Prompts by class and rules, with how many sessions each appeared in,
    /// most frequent first.
    fn causes(&self) -> Vec<(Cause, usize, usize)> {
        let mut causes: BTreeMap<Cause, (usize, BTreeSet<&str>)> = BTreeMap::new();
        for (session, prompts) in &self.sessions {
            if self.unsealed.contains(session) {
                continue;
            }
            for cause in prompts {
                let entry = causes.entry(cause.clone()).or_default();
                entry.0 += 1;
                entry.1.insert(session);
            }
        }
        let mut causes: Vec<_> = causes
            .into_iter()
            .map(|(cause, (count, sessions))| (cause, count, sessions.len()))
            .collect();
        causes.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
        causes
    }
}

/// A ratio in tenths, rounded, as `1.2`.
fn tenths(numerator: usize, denominator: usize) -> String {
    let tenths = (numerator * 10 + denominator / 2) / denominator.max(1);
    format!("{}.{}", tenths / 10, tenths % 10)
}

/// The median of sorted counts, in tenths.
fn median(sorted: &[usize]) -> String {
    let middle = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        tenths(sorted[middle], 1)
    } else {
        tenths(sorted[middle - 1] + sorted[middle], 2)
    }
}

/// The prompts that the grants suggested under Policy would have removed:
/// every approval of a grant that Keel suggests.
fn removable(answers: &crate::Answers) -> usize {
    answers
        .grants
        .values()
        .filter(|entry| crate::worth_admitting(entry))
        .map(|entry| entry.approved)
        .sum()
}

/// How often the sessions prompted, what stopped them, and how much of it
/// the suggested policy would remove.
fn prompt_rate(html: &mut String, rate: &PromptRate, answers: &crate::Answers) {
    html.push_str("<article class=\"chain\">");
    section_open(html, "prompt-rate", "Prompt rate");
    let mut counts = rate.counts();
    counts.sort_unstable();
    if counts.is_empty() {
        html.push_str(
            "<p class=\"lede\">No sealed session to count.</p></div></section></article>",
        );
        return;
    }
    let sessions = counts.len();
    let total: usize = counts.iter().sum();
    let quiet = counts.iter().filter(|count| **count == 0).count();
    let _ = write!(
        html,
        "<p class=\"verdict\">{total} {} in {sessions} sealed {}: {} per session on average, \
         and {quiet} {} had none.</p><ol class=\"ticket\">",
        plural(total, "prompt", "prompts"),
        plural(sessions, "session", "sessions"),
        tenths(total, sessions),
        plural(quiet, "session", "sessions"),
    );
    let removed = removable(answers);
    let tiles = [
        (
            "accent",
            "pending",
            "Mean",
            tenths(total, sessions),
            "prompts per session".to_owned(),
        ),
        (
            "accent",
            "pending",
            "Median",
            median(&counts),
            "prompts per session".to_owned(),
        ),
        (
            "good",
            "ok",
            "No prompt",
            quiet.to_string(),
            format!("of {sessions} sessions"),
        ),
        (
            "good",
            "ok",
            "Removable",
            removed.to_string(),
            format!("of {total} prompts, by the grants under Policy"),
        ),
    ];
    for (tone, glyph, label, value, of) in tiles {
        let _ = write!(
            html,
            "<li class=\"rung tone-{tone}\"><span class=\"rung-tier\">{label}</span><p \
             class=\"rung-outcome\">{}{value}</p><p class=\"rung-count\">{of}</p></li>",
            icon(glyph),
        );
    }
    html.push_str("</ol>");
    let causes = rate.causes();
    if !causes.is_empty() {
        html.push_str(
            "<p class=\"subhead\">What stopped them, by the rules on each prompt</p><ul \
             class=\"findings\">",
        );
        for ((class, rules), count, seen) in causes {
            let why = format!(
                "{count} {} ({}% of all) in {seen} {}.",
                plural(count, "prompt", "prompts"),
                (count * 100 + total / 2) / total,
                plural(seen, "session", "sessions"),
            );
            policy_finding(
                html,
                "accent",
                "pending",
                &escape(&label(&class)),
                &codes(&rules),
                &why,
            );
        }
        html.push_str("</ul>");
    }
    if !rate.unsealed.is_empty() {
        let count = rate.unsealed.len();
        let _ = write!(
            html,
            "<p class=\"lede\">{count} {} not counted because a chain is not sealed or not \
             authenticated.</p>",
            plural(count, "session was", "sessions were"),
        );
    }
    html.push_str("</div></section></article>");
}

/// The grants that would have removed the prompts of every named session,
/// counted the way `keel report --approvals` counts them (PLAN D109), and the
/// terminal commands that draft and accept them. The page changes no policy.
fn policy(
    html: &mut String,
    sessions: &[String],
    answers: &crate::Answers,
    sealed: usize,
    skipped: usize,
) {
    html.push_str("<article class=\"chain\">");
    section_open(html, "policy", "Policy");
    let _ = write!(
        html,
        "<p class=\"lede\">Grants that would have removed the prompts in {sealed} sealed {}. Keel \
         suggests a grant only when you approved it in {} or more sessions and never denied it. \
         This page changes no policy: draft and accept one in the terminal.</p>",
        plural(sealed, "session", "sessions"),
        crate::APPROVAL_SESSIONS,
    );
    let mut suggested = Vec::new();
    html.push_str("<ul class=\"findings\">");
    for (grants, entry) in &answers.grants {
        grant_finding(html, grants, entry, &mut suggested);
    }
    for (reason, count) in &answers.prompt_only_reasons {
        let why = format!(
            "{count} {} carried this reason. No grant answers it, so it always asks.",
            plural(*count, "prompt", "prompts"),
        );
        policy_finding(
            html,
            "muted",
            "pending",
            "No grant answers it",
            &format!("<code>{}</code>", shown(reason)),
            &why,
        );
    }
    html.push_str("</ul>");
    if answers.grants.is_empty() && answers.prompt_only_reasons.is_empty() {
        html.push_str("<p class=\"lede\">No prompt was answered in these sessions.</p>");
    }
    if skipped > 0 {
        let _ = write!(
            html,
            "<p class=\"lede\">{skipped} {} not counted: still running, unsealed, or without an \
             authenticated chain.</p>",
            plural(skipped, "session was", "sessions were"),
        );
    }
    if !suggested.is_empty() {
        draft_commands(html, sessions);
    }
    html.push_str("</div></section></article>");
}

/// The whole page around the rendered chains.
fn page(body: &str, generated_ms: u64) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; \
         style-src 'unsafe-inline'\"><meta name=\"referrer\" content=\"no-referrer\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <meta name=\"color-scheme\" content=\"light dark\">\
         <title>Keel session report</title><style>{STYLE}</style></head><body>{SPRITE}\
         <main class=\"page\">{body}<footer class=\"colophon\"><span>Written by <code>keel \
         report --html</code> at {}</span><span>Static page: no scripts, no remote content.\
         </span><span>The audit chain is the record. This page is a view of it.</span></footer>\
         </main></body></html>\n",
        escape(&utc(generated_ms))
    )
}

const SPRITE: &str = "<svg width=\"0\" height=\"0\" style=\"position:absolute\" \
aria-hidden=\"true\"><symbol id=\"i-ok\" viewBox=\"0 0 20 20\"><circle cx=\"10\" cy=\"10\" \
r=\"8\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.75\"/><path d=\"M6.4 10.3l2.4 \
2.4 4.8-5.2\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.9\" \
stroke-linecap=\"round\" stroke-linejoin=\"round\"/></symbol><symbol id=\"i-pending\" \
viewBox=\"0 0 20 20\"><circle cx=\"10\" cy=\"10\" r=\"8\" fill=\"none\" stroke=\"currentColor\" \
stroke-width=\"1.75\"/><path d=\"M10 5.6v5.2\" stroke=\"currentColor\" stroke-width=\"2.1\" \
stroke-linecap=\"round\"/><circle cx=\"10\" cy=\"14\" r=\"1.2\" fill=\"currentColor\"/></symbol>\
<symbol id=\"i-deny\" viewBox=\"0 0 20 20\"><circle cx=\"10\" cy=\"10\" r=\"8\" fill=\"none\" \
stroke=\"currentColor\" stroke-width=\"1.75\"/><path d=\"M7.2 7.2l5.6 5.6M12.8 7.2l-5.6 5.6\" \
stroke=\"currentColor\" stroke-width=\"1.9\" stroke-linecap=\"round\"/></symbol></svg>";

const STYLE: &str = r#"
:root{color-scheme:light dark;--paper:#f5f5f2;--surface:#fbfbf9;--ink:#1a1a18;--ink-2:#45443f;--muted:#6b6a63;--rule:#e2e1da;--rule-strong:#c7c6bd;--code-bg:#ecebe5;--accent:#1f63c2;--good:#157a2a;--good-fill:#2e9e4a;--warning:#8a5b00;--warning-fill:#e0a400;--serious:#b04e1a;--serious-fill:#d9682e;--critical:#b32424;--critical-fill:#d23c3c;
--display:Charter,"Bitstream Charter","Iowan Old Style","Sitka Text",Cambria,Georgia,serif;--sans:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",sans-serif;--mono:ui-monospace,"SF Mono","JetBrains Mono","Cascadia Mono",Menlo,Consolas,monospace;--page:1120px;--margin:150px;--gutter:40px}
@media (prefers-color-scheme:dark){:root{--paper:#121211;--surface:#1a1a18;--ink:#ededea;--ink-2:#c6c5bb;--muted:#938f86;--rule:#2b2b28;--rule-strong:#3f3e39;--code-bg:#232321;--accent:#6aa4f0;--good:#5ccf6c;--good-fill:#34b24e;--warning:#f2b73a;--warning-fill:#d9a21a;--serious:#f59a6a;--serious-fill:#e0703a;--critical:#f07070;--critical-fill:#d94848}}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.5 var(--sans);-webkit-font-smoothing:antialiased}
.page{max-width:var(--page);margin:0 auto;padding:44px 40px 72px}
p{margin:0}code{font-family:var(--mono);font-size:.9em}
a{color:inherit;text-decoration:underline;text-decoration-color:var(--rule-strong);text-underline-offset:3px}a:hover{text-decoration-color:currentColor}
.ic{width:1em;height:1em;flex:none;vertical-align:-.15em}.none{color:var(--muted)}.wrap{overflow-wrap:anywhere}
.tone-good{--tone:var(--good);--tone-fill:var(--good-fill)}.tone-warning{--tone:var(--warning);--tone-fill:var(--warning-fill)}.tone-serious{--tone:var(--serious);--tone-fill:var(--serious-fill)}.tone-critical{--tone:var(--critical);--tone-fill:var(--critical-fill)}.tone-accent{--tone:var(--accent);--tone-fill:var(--accent)}.tone-muted{--tone:var(--muted);--tone-fill:var(--rule-strong)}
.tag{display:inline-flex;align-items:center;gap:5px;font-size:12px;font-weight:600;line-height:1;white-space:nowrap;padding:4px 7px;border-radius:3px;color:var(--tone,var(--ink-2));background:color-mix(in srgb,var(--tone,var(--muted)) 11%,transparent)}
.chip{display:inline-block;font:600 11.5px/1 var(--mono);padding:4px 6px;border-radius:3px;border:1px solid var(--rule-strong);color:var(--ink-2);white-space:nowrap}.chips{display:inline-flex;flex-wrap:wrap;gap:4px}
details>summary{cursor:pointer;list-style:none}details>summary::-webkit-details-marker{display:none}
details>summary::before{content:"";display:inline-block;width:7px;height:7px;margin:0 8px 1px 0;border-right:1.5px solid var(--muted);border-bottom:1.5px solid var(--muted);transform:rotate(-45deg);transition:transform .15s ease}
details[open]>summary::before{transform:rotate(45deg)}
summary:focus-visible,a:focus-visible{outline:2px solid var(--accent);outline-offset:3px;border-radius:2px}
.chain+.chain{margin-top:64px}
.masthead{display:grid;grid-template-columns:1fr auto;gap:0 24px;align-items:baseline;padding-bottom:22px;border-bottom:2px solid var(--ink)}
.brand{font-family:var(--display);font-size:16px;color:var(--ink-2)}.brand strong{font-weight:600;color:var(--ink)}
.engine{font-size:12.5px;color:var(--muted);text-align:right}
.subject{grid-column:1/-1;margin-top:30px}.publisher{font-size:16px;color:var(--ink-2);margin-bottom:2px}
.artifact{margin:0;font:500 34px/1.15 var(--display);letter-spacing:-.012em;overflow-wrap:anywhere}
.revision{margin-top:10px;font-size:13px;color:var(--ink-2)}.revision code{overflow-wrap:anywhere}
.fields{grid-column:1/-1;display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));margin:26px 0 0;border-top:1px solid var(--rule-strong)}
.fields>div{padding:12px 18px 2px 0;border-right:1px solid var(--rule)}.fields>div+div{padding-left:18px}.fields>div:last-child{border-right:0}
.fields dt{font-size:12.5px;color:var(--muted);margin-bottom:3px}.fields dd{margin:0;font-size:14px;overflow-wrap:anywhere}
.fields dd.state{font-weight:600;color:var(--tone)}.fields dd.state .ic{margin-right:6px}
.fields dd .sub{display:block;font-size:12px;font-weight:400;color:var(--muted);margin-top:1px}
.toc{grid-column:1/-1;display:flex;flex-wrap:wrap;gap:6px 22px;margin-top:22px;font-size:13px;color:var(--ink-2)}
.section{display:grid;grid-template-columns:var(--margin) minmax(0,1fr);column-gap:var(--gutter);padding:38px 0 10px;border-top:1px solid var(--rule)}
.masthead+.section{border-top:0}
.section>h2{grid-column:1;margin:0;font:500 20px/1.25 var(--display);position:sticky;top:24px;align-self:start}
.section>.content{grid-column:2;min-width:0}
.lede{color:var(--ink-2);max-width:68ch;margin-bottom:14px}.lede.note{margin-top:10px;font-size:13.5px}
.subhead{font-size:13px;font-weight:600;color:var(--muted);margin:24px 0 4px}
.findings+.lede{margin-top:14px}
.verdict{font:500 27px/1.3 var(--display);letter-spacing:-.01em;max-width:60ch;margin-bottom:24px;text-wrap:pretty}
.ticket{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:repeat(4,minmax(0,1fr));border:1px solid var(--rule-strong);background:var(--surface)}
.rung{padding:0 18px 18px;border-left:1px solid var(--rule);display:flex;flex-direction:column;gap:5px}.rung:first-child{border-left:0}
.rung::before{content:"";display:block;height:6px;margin:0 -18px 14px;background:var(--tone-fill)}
.rung-tier{font-size:13px;font-weight:600;color:var(--ink-2)}
.rung-outcome{display:flex;align-items:center;gap:8px;font:600 26px/1.15 var(--display);font-variant-numeric:tabular-nums}.rung-outcome .ic{width:20px;height:20px;color:var(--tone)}
.rung-count{font-size:13px;color:var(--muted)}.rung-meaning{font-size:13.5px;line-height:1.4;color:var(--ink-2);margin-top:auto;padding-top:10px}
.findings{list-style:none;margin:0;padding:0}
.finding{position:relative;padding:14px 0 14px 18px;border-top:1px solid var(--rule)}.finding:last-child{border-bottom:1px solid var(--rule)}
.finding::before{content:"";position:absolute;left:0;top:17px;bottom:17px;width:3px;border-radius:2px;background:var(--tone-fill)}
.finding-head{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
.finding-label{font-size:16px;font-weight:600;margin-top:8px}.finding-label code{font-size:15px}
.finding-why{font-size:14px;color:var(--ink-2);margin-top:3px}
.finding .rule>summary{font-size:13px;color:var(--muted);margin-top:8px}
.cel{display:block;margin:8px 0 2px;padding:8px 10px;background:var(--code-bg);border-radius:4px;font-size:13px;color:var(--ink-2);overflow-wrap:anywhere}
.gaps{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 36px}
.gap{display:grid;grid-template-columns:16px minmax(0,1fr);gap:10px;padding:10px 0;border-top:1px solid var(--rule);font-size:14px}
.gap .ic{width:16px;height:16px;margin-top:3px;color:var(--tone,var(--muted))}
.gap code{display:block;font-size:11.5px;color:var(--muted);margin-top:2px;overflow-wrap:anywhere}
.outcome{display:flex;align-items:center;gap:10px;font:500 22px/1.3 var(--display);margin-bottom:8px}.outcome .ic{width:22px;height:22px;color:var(--tone)}
.kv{display:grid;grid-template-columns:170px minmax(0,1fr);gap:0;margin:0;font-size:13.5px}
.kv dt,.kv dd{padding:7px 0;border-top:1px solid var(--rule)}.kv dt{color:var(--muted);padding-right:16px}.kv dd{margin:0;overflow-wrap:anywhere}
.tensors>summary{font-size:14px;font-weight:600;padding:2px 0 10px}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;font-weight:600;color:var(--muted);font-size:12.5px;padding:8px 10px;border-bottom:1px solid var(--rule-strong);background:var(--paper)}
td{padding:6px 10px;border-bottom:1px solid var(--rule);vertical-align:top}
.num{text-align:right;font-variant-numeric:tabular-nums;font-family:var(--mono);font-size:12.5px;width:1%;white-space:nowrap}th.num{font-family:var(--sans)}
td.keep code{white-space:nowrap}
td.origin{font:12px/1.4 var(--mono);color:var(--muted);overflow-wrap:anywhere;min-width:16rem}
.colophon{margin-top:44px;padding-top:14px;border-top:2px solid var(--ink);display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:6px 28px;font-size:12px;color:var(--muted)}
@media (prefers-reduced-motion:reduce){details>summary::before{transition:none}}
@media (max-width:760px){.page{padding:28px 18px 48px}.artifact{font-size:26px}.verdict{font-size:22px}.masthead{grid-template-columns:1fr}.engine{text-align:left}
.fields{grid-template-columns:1fr 1fr;gap:0 18px}.fields>div{border-right:0;padding:12px 0 2px}.fields>div+div{padding-left:0}
.section{grid-template-columns:1fr;row-gap:12px;padding-top:28px}.section>h2{position:static}.section>.content{grid-column:1}
.ticket{grid-template-columns:1fr 1fr}.rung:nth-child(3){border-left:0}.gaps{grid-template-columns:1fr}.kv{grid-template-columns:minmax(110px,38%) minmax(0,1fr)}}
@media print{@page{margin:14mm 12mm}body{background:#fff;font-size:11.5px}.page{max-width:none;padding:0}.toc{display:none}.section>h2{position:static}
.ticket,.finding,.gap{break-inside:avoid}details:not([open])::details-content{content-visibility:visible}details>summary::before{display:none}
.rung::before,.finding::before,.tag{print-color-adjust:exact;-webkit-print-color-adjust:exact}}
"#;

#[cfg(test)]
mod tests {
    use super::{Chain, escape, page, render_chain, utc};
    use keel_audit::{AuditPayload, AuditRecord};
    use std::collections::BTreeMap;

    fn record(seq: u64, event: &str, action: Option<u64>, fields: &[(&str, &str)]) -> AuditRecord {
        AuditRecord {
            seq,
            run_id: "run-1".to_owned(),
            previous_hash: String::new(),
            payload: AuditPayload {
                timestamp_ms: 1_797_751_682_184 + seq * 1000,
                event: event.to_owned(),
                action_id: action,
                fields: fields
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect::<BTreeMap<_, _>>(),
            },
            record_hash: String::new(),
            mac: String::new(),
        }
    }

    const CHAIN: Chain<'static> = Chain {
        number: 1,
        name: "audit-1-ab-0.ndjson",
        key: "cc6dd1429310da3c0000",
        sealed: true,
        truncated: false,
    };

    fn session() -> Vec<AuditRecord> {
        let gate = |decision: &'static str, host: &'static str| {
            vec![
                ("action_class", "egress"),
                (
                    "outcome",
                    if decision == "deny" {
                        "denied"
                    } else {
                        "executed"
                    },
                ),
                ("gate_decision", decision),
                ("gate_authority", "operator"),
                ("gate_host", host),
                ("gate_time_ms", "5527"),
                ("prompt_presented", "true"),
                ("rules", r#"["intent:egress-host","kernel:minimum-rank"]"#),
                ("want", r#"["egress:example.com"]"#),
                ("origin", "curl <script>alert(1)</script> <- bash"),
            ]
        };
        vec![
            record(
                0,
                "kernel.run-admitted",
                None,
                &[
                    (
                        "manifest",
                        r#"{"run":{"harness":"claude","isolation":"vm"},"authority":{"egress_hosts":["api.anthropic.com"]}}"#,
                    ),
                    ("manifest_sha256", "4195c3c3"),
                ],
            ),
            record(
                1,
                "kernel.action",
                Some(10),
                &[("action_class", "egress"), ("outcome", "attempted")],
            ),
            record(
                2,
                "kernel.action",
                Some(10),
                &gate("approve", "example.com:443"),
            ),
            record(
                3,
                "kernel.action",
                Some(14),
                &gate("deny", "example.org:443"),
            ),
            record(
                4,
                "kernel.action",
                Some(20),
                &[
                    ("action_class", "egress"),
                    ("outcome", "denied"),
                    ("rules", r#"["kernel:single-label-host"]"#),
                    ("target_hash", "e1e1077d43463609630936"),
                ],
            ),
            record(
                5,
                "kernel.model-reservation",
                None,
                &[("actual_tokens", "943")],
            ),
            record(
                6,
                "kernel.run-teardown",
                None,
                &[
                    ("ok", "true"),
                    ("stop_reason", "exited"),
                    ("check.0.scratch", "ok: removed"),
                ],
            ),
        ]
    }

    #[test]
    fn utc_names_the_civil_date() {
        assert_eq!(utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc(951_782_400_000), "2000-02-29 00:00:00 UTC");
        assert_eq!(utc(1_797_751_682_184), "2026-12-20 07:28:02 UTC");
        assert_eq!(utc(4_102_444_799_000), "2099-12-31 23:59:59 UTC");
    }

    #[test]
    fn escape_leaves_no_markup() {
        assert_eq!(
            escape(r#"<a href="x">'&'</a>"#),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;"
        );
    }

    #[test]
    fn guest_text_cannot_add_markup_to_the_page() {
        let html = page(&render_chain("run-1", &CHAIN, &session()), 0);
        assert!(!html.contains("<script"));
        assert!(html.contains("curl &lt;script&gt;alert(1)&lt;/script&gt; &lt;- bash"));
        assert!(html.contains("default-src 'none'; style-src 'unsafe-inline'"));
    }

    #[test]
    fn prompts_refusals_and_admission_are_shown() {
        let html = render_chain("run-1", &CHAIN, &session());
        assert!(html.contains("Authenticated and sealed"));
        assert!(html.contains("7 records verified"));
        assert!(html.contains("2 actions stopped for a person: 1 approved, 1 denied."));
        assert!(html.contains("Policy refused 1 more without asking."));
        assert!(html.contains("943 tokens used"));
        assert!(html.contains("Approved once"));
        assert!(html.contains("Denied</span>"));
        assert!(html.contains("waited 5.5 s"));
        assert!(html.contains("<code>example.org:443</code>"));
        assert!(html.contains("<code>kernel:single-label-host</code>"));
        assert!(html.contains("hash e1e1077d4346"));
        assert!(html.contains("The grant that admits it is <code>egress:example.com</code>."));
        assert!(html.contains("<dt>Harness</dt><dd><code>claude</code></dd>"));
        assert!(html.contains("<code>api.anthropic.com</code>"));
        assert!(html.contains("Every teardown check passed."));
        assert!(html.contains("keel audit verify audit-1-ab-0.ndjson audit-1-ab-0.key"));
        assert!(html.contains("id=\"c1-prompts\""));
    }

    #[test]
    fn the_policy_section_suggests_only_what_was_always_approved() {
        let mut answers = crate::Answers::default();
        let entry = |approved, denied, sessions: &[&str], below_floor| crate::GrantAnswers {
            sessions: sessions
                .iter()
                .map(|session| (*session).to_owned())
                .collect(),
            approved,
            denied,
            below_floor,
        };
        answers.grants.insert(
            vec!["egress:files.pythonhosted.org".to_owned()],
            entry(3, 0, &["run-1", "run-2"], 1),
        );
        answers.grants.insert(
            vec!["egress:example.com".to_owned()],
            entry(1, 0, &["run-1"], 0),
        );
        answers
            .grants
            .insert(vec!["egress:example.org".to_owned()], entry(0, 1, &[], 0));
        answers
            .prompt_only_reasons
            .insert("payload:flow".to_owned(), 2);
        let mut html = String::new();
        super::policy(
            &mut html,
            &["run-1".to_owned(), "run-2".to_owned()],
            &answers,
            2,
            1,
        );
        assert!(html.contains("<code>--allow registry:pypi</code>"));
        assert!(html.contains("Approved 3 times in 2 sessions. 1 of those came after"));
        assert!(html.contains("Approved, not yet suggested"));
        assert!(html.contains("<code>egress:example.com</code>"));
        assert!(html.contains("Denied, not suggested"));
        assert!(html.contains("Denied once."));
        assert!(html.contains("<code>payload:flow</code>"));
        assert!(html.contains("1 session was not counted"));
        assert!(html.contains("keel report --approvals run-1 run-2 --draft-policy"));
        assert!(html.contains("This page changes no policy"));
    }

    #[test]
    fn no_draft_commands_without_a_suggestion() {
        let mut answers = crate::Answers::default();
        answers.grants.insert(
            vec!["egress:example.com".to_owned()],
            crate::GrantAnswers {
                sessions: std::iter::once("run-1".to_owned()).collect(),
                approved: 1,
                ..crate::GrantAnswers::default()
            },
        );
        let mut html = String::new();
        super::policy(&mut html, &["run-1".to_owned()], &answers, 1, 0);
        assert!(html.contains("Keel suggests it after 2 sessions."));
        assert!(!html.contains("--draft-policy"));
    }

    #[test]
    fn the_prompt_rate_counts_sealed_sessions_and_groups_causes() {
        let mut rate = super::PromptRate::default();
        rate.add("run-1", true, &session());
        rate.add("run-2", true, &session()[..1]);
        rate.add("run-3", false, &session());
        let mut answers = crate::Answers::default();
        answers.grants.insert(
            vec!["egress:example.com".to_owned()],
            crate::GrantAnswers {
                sessions: ["run-1".to_owned(), "run-4".to_owned()]
                    .into_iter()
                    .collect(),
                approved: 1,
                ..crate::GrantAnswers::default()
            },
        );
        let mut html = String::new();
        super::prompt_rate(&mut html, &rate, &answers);
        assert!(html.contains(
            "2 prompts in 2 sealed sessions: 1.0 per session on average, and 1 session had none."
        ));
        assert!(html.contains("Median</span>"));
        assert!(html.contains("of 2 prompts, by the grants under Policy"));
        assert!(html.contains("<code>intent:egress-host</code>"));
        assert!(html.contains("2 prompts (100% of all) in 1 session."));
        assert!(html.contains("1 session was not counted because a chain is not sealed or not"));
    }

    #[test]
    fn no_sealed_session_means_no_rate() {
        let mut rate = super::PromptRate::default();
        rate.add("run-1", false, &session());
        let mut html = String::new();
        super::prompt_rate(&mut html, &rate, &crate::Answers::default());
        assert!(html.contains("No sealed session to count."));
    }

    #[test]
    fn a_chain_that_does_not_authenticate_is_named_not_drawn() {
        let mut html = String::new();
        super::not_drawn(
            &mut html,
            &["audit-1.ndjson: legacy <signature>".to_owned()],
        );
        assert!(html.contains("1 chain was not drawn because it does not authenticate."));
        assert!(html.contains("legacy &lt;signature&gt;"));
        let many: Vec<String> = (0..7)
            .map(|chain| format!("audit-{chain}.ndjson"))
            .collect();
        let mut capped = String::new();
        super::not_drawn(&mut capped, &many);
        assert!(capped.contains("audit-4.ndjson") && !capped.contains("audit-5.ndjson"));
        assert!(capped.contains("And 2 more."));
        let mut empty = String::new();
        super::not_drawn(&mut empty, &[]);
        assert!(empty.is_empty());
    }

    #[test]
    fn ratios_round_to_tenths() {
        assert_eq!(super::tenths(39, 32), "1.2");
        assert_eq!(super::tenths(0, 5), "0.0");
        assert_eq!(super::median(&[0, 0, 1, 3]), "0.5");
        assert_eq!(super::median(&[0, 2, 9]), "2.0");
    }

    #[test]
    fn counts_read_as_words() {
        assert_eq!(super::grouped(87_488), "87,488");
        assert_eq!(super::grouped(999), "999");
        assert_eq!(super::grouped(1_000_000), "1,000,000");
        assert_eq!(super::duration(134_000), "2 min 14 s");
        assert_eq!(super::duration(9_000), "9 s");
    }

    #[test]
    fn an_unsealed_chain_says_so() {
        let open = Chain {
            sealed: false,
            truncated: true,
            ..CHAIN
        };
        let html = render_chain("run-1", &open, &session()[..3]);
        assert!(html.contains("Authenticated, not sealed"));
        assert!(html.contains("partial last record left out"));
        assert!(html.contains("no teardown record"));
    }
}
