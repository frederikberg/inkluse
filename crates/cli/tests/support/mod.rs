//! What every test of the `inkluse` binary uses: a computer of its own to
//! run it on, and the check that each `--json` document it prints validates
//! against the JSON Schema `inkluse schema --json` prints.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use serde_json::{Value, json};

/// A TOML string for a path.
pub fn q(p: &Path) -> String {
    format!("{:?}", p.display().to_string())
}

/// One computer: its own configuration, state directory and local copy.
pub struct Env {
    pub dir: tempfile::TempDir,
    pub config: PathBuf,
}

impl Env {
    pub fn new(extra: &str) -> Env {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let top = format!(
            "state_dir = {}\nlocal_copy = {}\n",
            q(&dir.path().join("state")),
            q(&dir.path().join("local-copy.db"))
        );
        // Top-level keys before the first table.
        let (keys, tables) = match extra.find("\n[") {
            Some(i) => extra.split_at(i + 1),
            None => (extra, ""),
        };
        std::fs::write(&config, format!("{top}{keys}\n{tables}")).unwrap();
        Env { dir, config }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_inkluse"));
        c.arg("--config")
            .arg(&self.config)
            .args(args)
            .env("HOME", self.dir.path())
            .env_remove("XDG_CONFIG_HOME")
            .stdin(Stdio::null());
        c
    }

    /// Exit code, standard output, standard error.
    pub fn output(mut c: Command) -> (i32, String, String) {
        let out = c.output().unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    }

    pub fn run(&self, args: &[&str]) -> (i32, String, String) {
        Env::output(self.cmd(args))
    }

    /// Exit code and the JSON document of a `--json` run, validated.
    pub fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = vec!["--json"];
        all.extend_from_slice(args);
        json_of(self.run(&all), args)
    }

    /// As [`Env::json`], with the archive key on standard input (`fd:0`).
    pub fn owner(&self, key: &Path, args: &[&str]) -> (i32, Value) {
        let mut all = vec!["--json", "--archive-key-from", "fd:0"];
        all.extend_from_slice(args);
        let mut c = self.cmd(&all);
        c.stdin(std::fs::File::open(key).unwrap());
        json_of(Env::output(c), args)
    }
}

pub fn json_of((code, out, err): (i32, String, String), args: &[&str]) -> (i32, Value) {
    let doc = out
        .lines()
        .last()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
        .unwrap_or(Value::Null);
    if code != 0 {
        eprintln!("{args:?} exited {code}: {err}");
    }
    if !doc.is_null() {
        check(&doc);
    }
    (code, doc)
}

pub fn schema() -> &'static Value {
    static S: OnceLock<Value> = OnceLock::new();
    S.get_or_init(|| {
        let out = Command::new(env!("CARGO_BIN_EXE_inkluse"))
            .args(["--json", "schema"])
            .output()
            .unwrap();
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        doc["documents"].clone()
    })
}

/// The subset of JSON Schema the documents' schema uses: type, const, enum,
/// properties, required, additionalProperties, items, $ref, oneOf, anyOf,
/// allOf. Returns the first violation.
fn violation(root: &Value, s: &Value, v: &Value, at: &str) -> Option<String> {
    if let Some(r) = s["$ref"].as_str() {
        let name = r.strip_prefix("#/$defs/").expect("local refs only");
        return violation(root, &root["$defs"][name], v, at);
    }
    if let Some(t) = s.get("type") {
        let types: Vec<&str> = match t {
            Value::String(t) => vec![t.as_str()],
            Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
            _ => panic!("type {t}"),
        };
        let fits = types.iter().any(|t| match *t {
            "object" => v.is_object(),
            "array" => v.is_array(),
            "string" => v.is_string(),
            "integer" => v.is_i64() || v.is_u64(),
            "boolean" => v.is_boolean(),
            "null" => v.is_null(),
            other => panic!("type {other}"),
        });
        if !fits {
            return Some(format!("{at}: {v} is not {t}"));
        }
    }
    if let Some(c) = s.get("const") {
        if c != v {
            return Some(format!("{at}: {v} is not {c}"));
        }
    }
    if let Some(e) = s["enum"].as_array() {
        if !e.contains(v) {
            return Some(format!("{at}: {v} is not one of {s}", s = s["enum"]));
        }
    }
    for k in ["anyOf", "oneOf"] {
        if let Some(any) = s[k].as_array() {
            let fit: Vec<_> = any
                .iter()
                .filter(|x| violation(root, x, v, at).is_none())
                .collect();
            if fit.is_empty() || (k == "oneOf" && fit.len() > 1) {
                return Some(format!("{at}: {} schemas of {k} fit", fit.len()));
            }
        }
    }
    for x in s["allOf"].as_array().into_iter().flatten() {
        if let Some(e) = violation(root, x, v, at) {
            return Some(e);
        }
    }
    if let (Some(o), true) = (
        v.as_object(),
        s.get("properties").is_some() || s.get("required").is_some(),
    ) {
        for r in s["required"].as_array().into_iter().flatten() {
            if !o.contains_key(r.as_str().unwrap()) {
                return Some(format!("{at}: {r} is missing"));
            }
        }
        for (k, x) in o {
            match s["properties"].get(k) {
                Some(p) => {
                    if let Some(e) = violation(root, p, x, &format!("{at}.{k}")) {
                        return Some(e);
                    }
                }
                None if s["additionalProperties"] == json!(false) => {
                    return Some(format!("{at}: {k} is not in the schema"));
                }
                None => {}
            }
        }
    }
    if let (Some(a), Some(items)) = (v.as_array(), s.get("items")) {
        for (i, x) in a.iter().enumerate() {
            if let Some(e) = violation(root, items, x, &format!("{at}[{i}]")) {
                return Some(e);
            }
        }
    }
    None
}

/// The document validates against the schema; read from the local copy, it
/// carries `archive`.
pub fn check(doc: &Value) {
    let s = schema();
    if let Some(e) = violation(s, s, doc, "$") {
        panic!("{e}\n{doc}");
    }
}

/// Copies a directory tree (a folder vault).
pub fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let target = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_tree(&e.path(), &target);
        } else {
            std::fs::copy(e.path(), &target).unwrap();
        }
    }
}
