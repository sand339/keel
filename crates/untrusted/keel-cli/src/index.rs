//! A local `SQLite` index over every session, for review (PLAN D116).
//!
//! The index is derived and disposable: `keel index` rebuilds it from the
//! authenticated audit chains and the guest's recorded events, and deleting
//! it changes nothing. Only the verified prefix of each chain is indexed.
//! Guest rows (`tool_calls`, and the tool call an action is linked to) are the
//! guest's claim, as in the trace export.

use crate::export::{audit_chains, covering, guest_events_path, tool_calls};
use crate::{CliError, state_root, validate_session_id};
use keel_audit::{AuditRecord, RunKey, read_verified_prefix};
use rusqlite::{Connection, OpenFlags, params, types::ValueRef};
use std::{collections::BTreeMap, fs, path::PathBuf};

const SCHEMA: &str = "
CREATE TABLE sessions (
    session TEXT NOT NULL,
    run_id TEXT NOT NULL,
    chain TEXT NOT NULL,
    started_ms INTEGER,
    ended_ms INTEGER,
    sealed INTEGER NOT NULL,
    records INTEGER NOT NULL,
    harness TEXT,
    provider TEXT,
    model TEXT,
    isolation TEXT,
    keel_build TEXT
);
CREATE TABLE records (
    session TEXT NOT NULL,
    run_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    at_ms INTEGER NOT NULL,
    event TEXT NOT NULL,
    action_id INTEGER,
    fields TEXT NOT NULL
);
CREATE TABLE actions (
    session TEXT NOT NULL,
    run_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    action_id INTEGER,
    at_ms INTEGER NOT NULL,
    class TEXT,
    outcome TEXT,
    intent TEXT,
    host TEXT,
    rules TEXT,
    want TEXT,
    used TEXT,
    gate_decision TEXT,
    gate_time_ms INTEGER,
    tool_call_id TEXT,
    tool_name TEXT
);
CREATE TABLE tool_calls (
    session TEXT NOT NULL,
    run_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    summary TEXT NOT NULL,
    start_ms INTEGER NOT NULL,
    end_ms INTEGER
);
CREATE VIEW contacted_hosts AS
    SELECT session, run_id, action_id, MIN(at_ms) AS at_ms,
           date(MIN(at_ms) / 1000, 'unixepoch') AS day, host, tool_name
    FROM actions
    WHERE class = 'egress' AND outcome = 'executed' AND host IS NOT NULL
    GROUP BY session, run_id, action_id, host;
CREATE INDEX actions_host ON actions (host, at_ms);
CREATE INDEX records_event ON records (event, at_ms);
";

/// What one rebuild indexed.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct IndexSummary {
    /// Where the index was written.
    pub path: PathBuf,
    /// Chains indexed.
    pub chains: usize,
    /// Chains that failed authentication or could not be read.
    pub skipped: usize,
    /// Authenticated records indexed.
    pub records: usize,
    /// Executed egress actions whose audit names no host: the audit holds
    /// only a hash of a target no grant named (an out-of-intent host such as
    /// the model endpoint).
    pub unnamed_egress: usize,
}

/// The index file.
///
/// # Errors
///
/// Returns an error when neither `KEEL_STATE_DIR` nor `HOME` is set.
pub fn index_path() -> Result<PathBuf, CliError> {
    Ok(state_root()?.join("index.sqlite"))
}

fn sql_error(error: &rusqlite::Error) -> CliError {
    CliError::new(format!("index: {error}"))
}

fn integer(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Rebuilds the index from every session. The new index replaces the old
/// one only when it is complete.
///
/// # Errors
///
/// Returns an error when the sessions directory cannot be read or the index
/// cannot be written.
pub fn rebuild_index() -> Result<IndexSummary, CliError> {
    let path = index_path()?;
    let partial = path.with_extension("sqlite.partial");
    let _ = fs::remove_file(&partial);
    let mut connection = Connection::open(&partial).map_err(|error| sql_error(&error))?;
    connection
        .execute_batch(SCHEMA)
        .map_err(|error| sql_error(&error))?;
    let mut summary = IndexSummary::default();
    let transaction = connection
        .transaction()
        .map_err(|error| sql_error(&error))?;
    let root = state_root()?.join("sessions");
    let mut sessions = match fs::read_dir(&root) {
        Ok(entries) => entries
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| validate_session_id(name).is_ok())
            .collect::<Vec<_>>(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            return Err(CliError::new(format!(
                "cannot read {}: {error}",
                root.display()
            )));
        }
    };
    sessions.sort();
    for session in &sessions {
        let Ok(chains) = audit_chains(&root.join(session)) else {
            summary.skipped += 1;
            continue;
        };
        for chain in chains {
            let read = fs::read_to_string(chain.with_extension("key"))
                .ok()
                .and_then(|key| RunKey::from_hex(&key).ok())
                .and_then(|key| read_verified_prefix(&chain, &key).ok());
            let Some((records, status)) = read else {
                summary.skipped += 1;
                continue;
            };
            let guest = guest_events_path(&chain)
                .and_then(|path| fs::read_to_string(path).ok())
                .unwrap_or_default();
            let name = chain
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            insert_chain(
                &transaction,
                (session, name),
                &records,
                status.sealed,
                &guest,
                &mut summary,
            )
            .map_err(|error| sql_error(&error))?;
            summary.chains += 1;
            summary.records += records.len();
        }
    }
    transaction.commit().map_err(|error| sql_error(&error))?;
    drop(connection);
    fs::rename(&partial, &path)
        .map_err(|error| CliError::new(format!("cannot write {}: {error}", path.display())))?;
    summary.path = path;
    Ok(summary)
}

/// The host an action's record names: the egress grant it used or wanted,
/// or the host the operator was shown.
fn named_host(fields: &BTreeMap<String, String>) -> Option<String> {
    for key in ["used", "want"] {
        let grants = fields
            .get(key)
            .and_then(|grants| serde_json::from_str::<Vec<String>>(grants).ok())
            .unwrap_or_default();
        if let Some(host) = grants
            .iter()
            .find_map(|grant| grant.strip_prefix("egress:"))
        {
            return Some(host.to_owned());
        }
    }
    let host = fields.get("gate_host")?;
    Some(
        host.rsplit_once(':')
            .map_or(host.as_str(), |(name, _)| name)
            .to_owned(),
    )
}

/// One chain's row in `sessions`, with the admission manifest's facts.
fn insert_session(
    transaction: &rusqlite::Transaction<'_>,
    (session, chain, run_id): (&str, &str, &str),
    records: &[AuditRecord],
    sealed: bool,
) -> rusqlite::Result<()> {
    let manifest = records
        .iter()
        .find(|record| record.payload.event == "kernel.run-admitted")
        .and_then(|record| record.payload.fields.get("manifest"))
        .and_then(|manifest| crate::readable_manifest(manifest))
        .unwrap_or_default();
    let text = |value: &serde_json::Value| value.as_str().map(str::to_owned);
    transaction
        .execute(
            "INSERT INTO sessions VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                session,
                run_id,
                chain,
                records
                    .first()
                    .map(|record| integer(record.payload.timestamp_ms)),
                records
                    .last()
                    .map(|record| integer(record.payload.timestamp_ms)),
                sealed,
                integer(records.len() as u64),
                text(&manifest["run"]["harness"]),
                text(&manifest["model"]["provider"]),
                text(&manifest["model"]["model"]),
                text(&manifest["run"]["isolation"]),
                text(&manifest["keel_build"]),
            ],
        )
        .map(|_| ())
}

fn insert_chain(
    transaction: &rusqlite::Transaction<'_>,
    (session, chain): (&str, &str),
    records: &[AuditRecord],
    sealed: bool,
    guest: &str,
    summary: &mut IndexSummary,
) -> rusqlite::Result<()> {
    let run_id = records.first().map_or("", |record| record.run_id.as_str());
    insert_session(transaction, (session, chain, run_id), records, sealed)?;
    // Every record of one action shares its host, whichever record named it.
    let mut hosts = BTreeMap::new();
    for record in records {
        if let (Some(action), Some(host)) =
            (record.payload.action_id, named_host(&record.payload.fields))
        {
            hosts.entry(action).or_insert(host);
        }
    }
    let tools = tool_calls(guest);
    for tool in &tools {
        transaction.execute(
            "INSERT INTO tool_calls VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                session,
                run_id,
                tool.id,
                tool.name,
                tool.summary,
                integer(tool.start),
                tool.end.map(integer),
            ],
        )?;
    }
    let mut record_insert =
        transaction.prepare("INSERT INTO records VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")?;
    let mut action_insert = transaction.prepare(
        "INSERT INTO actions VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
    )?;
    for record in records {
        let payload = &record.payload;
        let fields = serde_json::to_string(&payload.fields).unwrap_or_default();
        record_insert.execute(params![
            session,
            run_id,
            integer(record.seq),
            integer(payload.timestamp_ms),
            payload.event,
            payload.action_id.map(integer),
            fields,
        ])?;
        if payload.event != "kernel.action" {
            continue;
        }
        let field = |key: &str| payload.fields.get(key).cloned();
        let waited = payload
            .fields
            .get("gate_time_ms")
            .and_then(|value| value.parse::<u64>().ok());
        let host = payload.action_id.and_then(|action| hosts.get(&action));
        if host.is_none()
            && field("action_class").as_deref() == Some("egress")
            && field("outcome").as_deref() == Some("executed")
        {
            summary.unnamed_egress += 1;
        }
        let tool = covering(
            &tools,
            payload.timestamp_ms.saturating_sub(waited.unwrap_or(0)),
        );
        action_insert.execute(params![
            session,
            run_id,
            integer(record.seq),
            payload.action_id.map(integer),
            integer(payload.timestamp_ms),
            field("action_class"),
            field("outcome"),
            field("intent"),
            host,
            field("rules"),
            field("want"),
            field("used"),
            field("gate_decision"),
            waited.map(integer),
            tool.map(|tool| tool.id.as_str()),
            tool.map(|tool| tool.name.as_str()),
        ])?;
    }
    Ok(())
}

/// Runs one read-only statement against the index and renders the result as
/// tab-separated rows under a header. NULL renders empty; a tab, newline, or
/// backslash in a value is escaped.
///
/// # Errors
///
/// Returns an error when the index is missing, the statement is not one
/// read-only statement, or `SQLite` refuses it.
pub fn query_index(sql: &str) -> Result<String, CliError> {
    let path = index_path()?;
    if !path.exists() {
        return Err(CliError::new(format!(
            "no index at {}; run `keel index` first",
            path.display()
        )));
    }
    let connection = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|error| sql_error(&error))?;
    connection
        .pragma_update(None, "query_only", true)
        .map_err(|error| sql_error(&error))?;
    render_query(&connection, sql)
}

fn render_query(connection: &Connection, sql: &str) -> Result<String, CliError> {
    let mut statement = connection.prepare(sql).map_err(|error| sql_error(&error))?;
    if !statement.readonly() {
        return Err(CliError::new(
            "index: only read-only statements are allowed",
        ));
    }
    let columns = statement.column_count();
    let mut output = statement
        .column_names()
        .map(escaped)
        .collect::<Vec<_>>()
        .join("\t");
    output.push('\n');
    let mut rows = statement.query([]).map_err(|error| sql_error(&error))?;
    while let Some(row) = rows.next().map_err(|error| sql_error(&error))? {
        let mut cells = Vec::with_capacity(columns);
        for column in 0..columns {
            let value = row.get_ref(column).map_err(|error| sql_error(&error))?;
            cells.push(match value {
                ValueRef::Null => String::new(),
                ValueRef::Integer(number) => number.to_string(),
                ValueRef::Real(number) => number.to_string(),
                ValueRef::Text(text) => escaped(&String::from_utf8_lossy(text)),
                ValueRef::Blob(blob) => format!("<{} bytes>", blob.len()),
            });
        }
        output.push_str(&cells.join("\t"));
        output.push('\n');
    }
    Ok(output)
}

fn escaped(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn record(seq: u64, at: u64, action: Option<u64>, fields: &[(&str, &str)]) -> AuditRecord {
        serde_json::from_value(json!({
            "seq": seq,
            "run_id": "run-1",
            "previous_hash": "",
            "payload": {
                "timestamp_ms": at,
                "event": if action.is_some() { "kernel.action" } else { "kernel.run-admitted" },
                "action_id": action,
                "fields": fields.iter().copied().collect::<BTreeMap<_, _>>(),
            },
            "record_hash": "",
            "mac": "",
        }))
        .unwrap()
    }

    fn indexed() -> Connection {
        let mut connection = Connection::open_in_memory().unwrap();
        connection.execute_batch(SCHEMA).unwrap();
        let records = [
            record(
                0,
                1_000,
                None,
                &[(
                    "manifest",
                    r#"{"run":{"harness":"claude"},"keel_build":"b1"}"#,
                )],
            ),
            // A prompted host: the gate record names it, the executed one not.
            record(
                1,
                2_000,
                Some(1),
                &[
                    ("action_class", "egress"),
                    ("outcome", "attempted"),
                    ("want", r#"["egress:docs.rs"]"#),
                ],
            ),
            record(
                2,
                2_400,
                Some(1),
                &[
                    ("action_class", "egress"),
                    ("outcome", "executed"),
                    ("gate_time_ms", "300"),
                ],
            ),
            // An admitted host.
            record(
                3,
                5_000,
                Some(2),
                &[
                    ("action_class", "egress"),
                    ("outcome", "executed"),
                    ("used", r#"["egress:crates.io"]"#),
                ],
            ),
            // The model endpoint: a hash only.
            record(
                4,
                6_000,
                Some(3),
                &[("action_class", "egress"), ("outcome", "executed")],
            ),
            // A denied host is not contacted.
            record(
                5,
                7_000,
                Some(4),
                &[
                    ("action_class", "egress"),
                    ("outcome", "denied"),
                    ("gate_host", "evil.example:443"),
                ],
            ),
        ];
        let guest = r#"{"received_ms":1900,"kind":"tool-call","phase":"start","id":"t1","name":"WebFetch","summary":"url=https://docs.rs"}"#;
        let transaction = connection.transaction().unwrap();
        let mut summary = IndexSummary::default();
        insert_chain(
            &transaction,
            ("session-1", "audit-1.ndjson"),
            &records,
            true,
            guest,
            &mut summary,
        )
        .unwrap();
        transaction.commit().unwrap();
        assert_eq!(summary.unnamed_egress, 1);
        connection
    }

    #[test]
    fn one_query_lists_the_hosts_contacted_in_a_range() {
        let connection = indexed();
        let output = render_query(
            &connection,
            "SELECT host, tool_name FROM contacted_hosts \
             WHERE at_ms BETWEEN 1000 AND 9000 ORDER BY host",
        )
        .unwrap();
        assert_eq!(
            output,
            "host\ttool_name\ncrates.io\tWebFetch\ndocs.rs\tWebFetch\n"
        );
        let early = render_query(
            &connection,
            "SELECT host FROM contacted_hosts WHERE at_ms < 3000",
        )
        .unwrap();
        assert_eq!(early, "host\ndocs.rs\n");
    }

    #[test]
    fn sessions_and_records_are_indexed() {
        let connection = indexed();
        let output = render_query(
            &connection,
            "SELECT harness, keel_build, sealed, records FROM sessions",
        )
        .unwrap();
        assert_eq!(
            output,
            "harness\tkeel_build\tsealed\trecords\nclaude\tb1\t1\t6\n"
        );
        let output = render_query(
            &connection,
            "SELECT json_extract(fields, '$.gate_host') FROM records WHERE seq = 5",
        )
        .unwrap();
        assert!(output.ends_with("evil.example:443\n"), "{output}");
    }

    #[test]
    fn queries_cannot_write() {
        let connection = indexed();
        for sql in [
            "DELETE FROM actions",
            "DROP TABLE sessions",
            "SELECT 1; DELETE FROM actions",
        ] {
            assert!(render_query(&connection, sql).is_err(), "{sql}");
        }
        assert_eq!(
            render_query(&connection, "SELECT count(*) AS n FROM actions").unwrap(),
            "n\n5\n"
        );
    }

    #[test]
    fn values_stay_on_one_line() {
        let connection = indexed();
        assert_eq!(
            render_query(
                &connection,
                "SELECT 'a\tb' || char(10) || 'c' AS v, NULL AS n"
            )
            .unwrap(),
            "v\tn\na\\tb\\nc\t\n"
        );
    }
}
