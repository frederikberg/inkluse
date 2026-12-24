//! Read-only SQL over the documented views, for agents and scripts: one
//! SELECT on a read-only connection whose views are the seatbelted ones
//! (`restrict`), behind an authorizer that allows reading the views of
//! [`crate::schema::VIEWS`] and calling a fixed list of pure functions, and
//! nothing else; with a row and a time limit.

use std::time::{Duration, Instant};

use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::types::ValueRef;
use serde::Serialize;

use crate::{Error, Replica, schema};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqlLimits {
    /// Rows returned at most; more are cut and `truncated` is set.
    pub max_rows: usize,
    /// Wall time the statement may run.
    pub timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SqlResult {
    pub columns: Vec<String>,
    /// Values as JSON: null, numbers, text; blobs as lowercase hex text.
    pub rows: Vec<Vec<serde_json::Value>>,
    pub truncated: bool,
}

/// Functions `sql` may call: SQLite's scalar, aggregate, date, JSON and
/// window functions that read nothing beyond their arguments.
const FUNCTIONS: &[&str] = &[
    "abs",
    "avg",
    "char",
    "coalesce",
    "concat",
    "concat_ws",
    "count",
    "cume_dist",
    "date",
    "datetime",
    "dense_rank",
    "first_value",
    "format",
    "glob",
    "group_concat",
    "hex",
    "ifnull",
    "iif",
    "instr",
    "json",
    "json_array",
    "json_array_length",
    "json_extract",
    "json_group_array",
    "json_group_object",
    "json_object",
    "json_quote",
    "json_type",
    "json_valid",
    "julianday",
    "lag",
    "last_value",
    "lead",
    "length",
    "like",
    "likelihood",
    "likely",
    "lower",
    "ltrim",
    "max",
    "min",
    "nth_value",
    "ntile",
    "nullif",
    "octet_length",
    "percent_rank",
    "printf",
    "quote",
    "rank",
    "replace",
    "round",
    "row_number",
    "rtrim",
    "sign",
    "string_agg",
    "strftime",
    "substr",
    "substring",
    "sum",
    "time",
    "timediff",
    "total",
    "trim",
    "typeof",
    "unicode",
    "unixepoch",
    "unlikely",
    "upper",
];

fn authorize(ctx: AuthContext<'_>) -> Authorization {
    let view = |name: &str| schema::view_names().any(|v| v.eq_ignore_ascii_case(name));
    let allowed = match ctx.action {
        AuthAction::Select | AuthAction::Recursive => true,
        // Reading a view is allowed anywhere. Reading a table is allowed
        // only on behalf of a view, which SQLite names as the accessor; a
        // WITH clause also names its own accessor, so `sql` refuses one that
        // takes a view's name (`cte_shadows_a_view`). A read naming no
        // column (a recursive WITH clause reading itself) reveals no value.
        AuthAction::Read {
            table_name,
            column_name,
        } => view(table_name) || ctx.accessor.is_some_and(view) || column_name.is_empty(),
        AuthAction::Function { function_name } => FUNCTIONS
            .iter()
            .any(|f| f.eq_ignore_ascii_case(function_name)),
        _ => false,
    };
    if allowed {
        Authorization::Allow
    } else {
        Authorization::Deny
    }
}

/// SQL split into identifiers (bare or quoted, unquoted and lowercased) and
/// single punctuation characters; string literals and comments dropped.
fn tokens(sql: &str) -> Vec<String> {
    lex(sql, false)
}

/// [`tokens`] with string literals too, which SQLite also accepts where it
/// expects a name (`'main'.'messages'`).
fn names_and_strings(sql: &str) -> Vec<String> {
    lex(sql, true)
}

fn lex(sql: &str, strings: bool) -> Vec<String> {
    let c: Vec<char> = sql.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        if ch.is_whitespace() {
            i += 1;
        } else if ch == '-' && c.get(i + 1) == Some(&'-') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if ch == '/' && c.get(i + 1) == Some(&'*') {
            i += 2;
            while i < c.len() && !(c[i] == '*' && c.get(i + 1) == Some(&'/')) {
                i += 1;
            }
            i += 2;
        } else if let Some(close) = match ch {
            '\'' => Some('\''),
            '"' => Some('"'),
            '`' => Some('`'),
            '[' => Some(']'),
            _ => None,
        } {
            let mut word = String::new();
            i += 1;
            while i < c.len() {
                if c[i] == close {
                    if close != ']' && c.get(i + 1) == Some(&close) {
                        word.push(close);
                        i += 2;
                        continue;
                    }
                    break;
                }
                word.push(c[i]);
                i += 1;
            }
            i += 1;
            if strings || ch != '\'' {
                out.push(word.to_lowercase());
            }
        } else if ch.is_alphanumeric() || ch == '_' || ch == '$' {
            let start = i;
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_' || c[i] == '$') {
                i += 1;
            }
            out.push(c[start..i].iter().collect::<String>().to_lowercase());
        } else {
            out.push(ch.to_string());
            i += 1;
        }
    }
    out
}

/// The name of a common table expression that takes a view's name:
/// `name [(columns)] AS [NOT] [MATERIALIZED] (`.
fn cte_shadows_a_view(sql: &str) -> Option<String> {
    let t = tokens(sql);
    for (i, name) in t.iter().enumerate() {
        if !schema::view_names().any(|v| v.eq_ignore_ascii_case(name)) {
            continue;
        }
        let mut j = i + 1;
        if t.get(j).map(String::as_str) == Some("(") {
            while j < t.len() && t[j] != ")" {
                j += 1;
            }
            j += 1;
        }
        if t.get(j).map(String::as_str) != Some("as") {
            continue;
        }
        j += 1;
        for word in ["not", "materialized"] {
            if t.get(j).map(String::as_str) == Some(word) {
                j += 1;
            }
        }
        if t.get(j).map(String::as_str) == Some("(") {
            return Some(name.clone());
        }
    }
    None
}

/// Lowercase names of everything in the database and in the temporary schema
/// that is not a documented view, and the schema name `main`.
fn internal_names(conn: &rusqlite::Connection) -> Result<std::collections::HashSet<String>, Error> {
    let mut names: std::collections::HashSet<String> = ["main".to_owned()].into();
    let mut st =
        conn.prepare("SELECT name FROM sqlite_master UNION SELECT name FROM sqlite_temp_master")?;
    for name in st.query_map([], |r| r.get::<_, String>(0))? {
        let name = name?.to_lowercase();
        if !schema::view_names().any(|v| v.eq_ignore_ascii_case(&name)) {
            names.insert(name);
        }
    }
    Ok(names)
}

fn json(v: ValueRef<'_>) -> serde_json::Value {
    match v {
        ValueRef::Null => serde_json::Value::Null,
        ValueRef::Integer(i) => i.into(),
        ValueRef::Real(f) => {
            serde_json::Number::from_f64(f).map_or(serde_json::Value::Null, Into::into)
        }
        ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned().into(),
        ValueRef::Blob(b) => inkluse_model::stable::hex(b).into(),
    }
}

impl Replica {
    /// Runs one read-only statement over the documented views, through the
    /// seatbelts.
    pub fn sql(&self, query: &str, limits: &SqlLimits) -> Result<SqlResult, Error> {
        run(self.reader()?, query, limits)
    }
}

fn run(
    mut conn: rusqlite::Connection,
    query: &str,
    limits: &SqlLimits,
) -> Result<SqlResult, Error> {
    let banned = internal_names(&conn)?;
    conn.authorizer(Some(authorize))?;
    let deadline = Instant::now() + limits.timeout;
    conn.progress_handler(1000, Some(move || Instant::now() > deadline))?;
    let refused = |e: rusqlite::Error| match e {
        rusqlite::Error::SqliteFailure(f, msg)
            if f.code == rusqlite::ErrorCode::AuthorizationForStatementDenied =>
        {
            Error::Refused(msg.unwrap_or_else(|| "not authorized".to_owned()))
        }
        rusqlite::Error::SqliteFailure(f, _)
            if f.code == rusqlite::ErrorCode::OperationInterrupted =>
        {
            Error::TimedOut
        }
        rusqlite::Error::MultipleStatement => Error::Refused("one statement only".to_owned()),
        rusqlite::Error::SqlInputError { msg, .. } if msg.starts_with("not authorized") => {
            Error::Refused(msg)
        }
        e => Error::Sqlite(e),
    };
    // The documented views a statement reads are the seatbelted temporary
    // ones that shadow the `main` ones by name, and the authorizer sees a
    // read through either as a read of the same tables, a bare row count of
    // a table included. So the statement may not name the schema `main` or
    // anything that is not a documented view.
    if let Some(name) = names_and_strings(query)
        .into_iter()
        .find(|t| banned.contains(t) || t.starts_with("sqlite_"))
    {
        return Err(Error::Refused(format!("{name} is not a documented view")));
    }
    if let Some(name) = cte_shadows_a_view(query) {
        return Err(Error::Refused(format!(
            "a WITH clause may not be named {name}"
        )));
    }
    let mut st = conn.prepare(query).map_err(refused)?;
    if !st.readonly() {
        return Err(Error::Refused("not a read-only statement".to_owned()));
    }
    let columns: Vec<String> = st.column_names().map(str::to_owned).collect();
    let n = columns.len();
    let mut rows = st.query([]).map_err(refused)?;
    let mut out = Vec::new();
    let mut truncated = false;
    while let Some(r) = rows.next().map_err(refused)? {
        if out.len() == limits.max_rows {
            truncated = true;
            break;
        }
        out.push(
            (0..n)
                .map(|i| r.get_ref(i).map(json))
                .collect::<Result<_, _>>()?,
        );
    }
    Ok(SqlResult {
        columns,
        rows: out,
        truncated,
    })
}
