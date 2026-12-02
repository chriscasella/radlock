//! `radlock mcp`: a Model Context Protocol server over stdio, so an AI assistant can
//! lock, unlock and check files for the user.
//!
//! **Passwords never pass through the assistant.** No tool takes a password or keyfile,
//! and none returns one. Anything the model sees ends up in transcripts and logs. When
//! a password is needed, Radlock's own window opens on the user's desktop with the path
//! filled in; the user types the password and clicks the button there, and the tool
//! returns only the outcome. So nothing is encrypted or decrypted without a person
//! confirming it, and deleting originals or replacing files stays the user's choice in
//! the window.
//!
//! The protocol is JSON-RPC 2.0, one message per line. Only what a tools-only server
//! needs is implemented: `initialize`, `ping`, `tools/list` and `tools/call`. Tool calls
//! run on their own threads (a window can stay open a long time), so pings are still
//! answered meanwhile. Nothing but protocol messages goes to stdout.

use radlock::{inspect, PayloadKind};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Newest first. A client asking for another version gets the newest.
const PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// The most items one encrypt call opens a window for (as many as Explorer passes).
const MAX_ENCRYPT_PATHS: usize = 100;

const INSTRUCTIONS: &str = "Radlock encrypts files and folders with a password, locally. \
The password is never given to you: encrypt, decrypt and verify open Radlock's window on \
the user's screen, the user types the password there, and the call returns when they are \
done (or close the window). Tell the user to look for the Radlock window before calling \
them. inspect needs no password. Paths must be full paths.";

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;

type Out = Arc<Mutex<io::Stdout>>;

/// Serves MCP on stdin/stdout until stdin closes.
pub fn serve() -> radlock::Result<()> {
    let out: Out = Arc::new(Mutex::new(io::stdout()));
    let mut workers = Vec::new();
    for line in io::stdin().lock().lines() {
        let line = line?;
        // Windows PowerShell 5.1 puts a byte-order mark before what it pipes in.
        let line = line.trim_start_matches('\u{feff}');
        if line.trim().is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                send(&out, &error(Value::Null, PARSE_ERROR, &e.to_string()));
                continue;
            }
        };
        if !msg.is_object() {
            send(
                &out,
                &error(Value::Null, INVALID_REQUEST, "expected a JSON object"),
            );
            continue;
        }
        // A request has an id; without one it's a notification, which gets no reply.
        let Some(id) = msg.get("id").cloned() else {
            continue;
        };
        let Some(method) = msg.get("method").and_then(Value::as_str) else {
            // A response to something we sent: we never send requests.
            if msg.get("result").is_none() && msg.get("error").is_none() {
                send(&out, &error(id, INVALID_REQUEST, "missing method"));
            }
            continue;
        };
        let params = msg.get("params").cloned().unwrap_or(Value::Null);
        match method {
            "tools/call" => {
                let out = out.clone();
                workers.push(std::thread::spawn(move || {
                    send(&out, &call_tool(id, &params));
                }));
            }
            _ => send(&out, &handle(id, method, &params)),
        }
        workers.retain(|w| !w.is_finished());
    }
    // stdin closed: let running calls report before exiting.
    for w in workers {
        let _ = w.join();
    }
    Ok(())
}

fn send(out: &Out, msg: &Value) {
    let mut out = out.lock().unwrap_or_else(|e| e.into_inner());
    // serde_json writes no newlines inside a message, so one line is one message.
    let _ = writeln!(out, "{msg}");
    let _ = out.flush();
}

fn result(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// Every request except tools/call.
fn handle(id: Value, method: &str, params: &Value) -> Value {
    match method {
        "initialize" => {
            let asked = params.get("protocolVersion").and_then(Value::as_str);
            let version = PROTOCOL_VERSIONS
                .iter()
                .find(|v| Some(**v) == asked)
                .unwrap_or(&PROTOCOL_VERSIONS[0]);
            result(
                id,
                json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "radlock",
                        "title": "Radlock",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "instructions": INSTRUCTIONS,
                }),
            )
        }
        "ping" => result(id, json!({})),
        "tools/list" => result(id, json!({ "tools": tools() })),
        _ => error(id, METHOD_NOT_FOUND, &format!("unknown method: {method}")),
    }
}

fn path_schema(description: &str) -> Value {
    json!({ "type": "string", "description": description })
}

/// The tool definitions. None of them has a password or keyfile field (a test checks).
pub fn tools() -> Value {
    json!([
        {
            "name": "inspect",
            "title": "Inspect a Radlock file",
            "description": "Read what a .radlock file's header says, without a password: \
                whether it holds a file or a folder, its size, whether it's compressed, \
                has recovery data or needs a keyfile. Opens no window.",
            "inputSchema": {
                "type": "object",
                "properties": { "path": path_schema("Full path of the .radlock file") },
                "required": ["path"],
            },
            "annotations": {
                "readOnlyHint": true,
                "idempotentHint": true,
                "openWorldHint": false,
            },
        },
        {
            "name": "verify",
            "title": "Check a Radlock file is intact",
            "description": "Check that a .radlock file opens with the user's password and \
                is undamaged, without decrypting anything to disk (for example, to check a \
                backup). Opens Radlock's window: the user types the password there and \
                clicks Test. Returns when they're done or close the window.",
            "inputSchema": {
                "type": "object",
                "properties": { "path": path_schema("Full path of the .radlock file") },
                "required": ["path"],
            },
            "annotations": {
                "readOnlyHint": true,
                "idempotentHint": true,
                "openWorldHint": false,
            },
        },
        {
            "name": "encrypt",
            "title": "Encrypt files or folders",
            "description": "Encrypt files or folders with a password into .radlock files. \
                Opens Radlock's encrypt window with the paths filled in: the user chooses \
                the password and options (including whether to delete the originals) and \
                clicks Encrypt. Several paths open one window, where they can be encrypted \
                separately or combined. Returns the output paths, or that the user \
                cancelled.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": {
                        "type": "array",
                        "items": path_schema("Full path of a file or folder"),
                        "minItems": 1,
                        "maxItems": MAX_ENCRYPT_PATHS,
                    },
                },
                "required": ["paths"],
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false,
            },
        },
        {
            "name": "decrypt",
            "title": "Decrypt a Radlock file",
            "description": "Decrypt a .radlock file next to it. Opens Radlock's decrypt \
                window: the user types the password and clicks Decrypt. A folder stays \
                unlocked in that window until the user clicks Close and Encrypt (or locks \
                the PC); the call returns as soon as it's decrypted. Returns the output \
                path, or that the user cancelled.",
            "inputSchema": {
                "type": "object",
                "properties": { "path": path_schema("Full path of the .radlock file") },
                "required": ["path"],
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false,
            },
        },
    ])
}

/// A tool's answer: text for the model, and whether it's an error.
fn tool_result(text: impl Into<String>, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": text.into() }],
        "isError": is_error,
    })
}

fn call_tool(id: Value, params: &Value) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return error(id, INVALID_PARAMS, "missing tool name");
    };
    let args = params.get("arguments").cloned().unwrap_or(json!({}));
    let outcome = match name {
        "inspect" => one_path(&args).and_then(|p| tool_inspect(&p)),
        "verify" => one_path(&args).and_then(|p| tool_verify(&p)),
        "decrypt" => one_path(&args).and_then(|p| tool_decrypt(&p)),
        "encrypt" => many_paths(&args).and_then(|p| tool_encrypt(&p)),
        _ => return error(id, INVALID_PARAMS, &format!("unknown tool: {name}")),
    };
    // Bad arguments are tool errors, so the model can see them and correct itself.
    result(
        id,
        match outcome {
            Ok(text) => tool_result(text, false),
            Err(text) => tool_result(text, true),
        },
    )
}

/// A full path that exists.
fn existing_path(raw: &str) -> Result<PathBuf, String> {
    let path = Path::new(raw);
    if raw.trim().is_empty() {
        return Err("The path is empty.".into());
    }
    if !path.is_absolute() {
        return Err(format!("Use a full path, not \"{raw}\"."));
    }
    if !path.exists() {
        return Err(format!("{raw} doesn't exist."));
    }
    Ok(path.to_path_buf())
}

fn one_path(args: &Value) -> Result<PathBuf, String> {
    let raw = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or("Missing \"path\" (a string).")?;
    existing_path(raw)
}

fn many_paths(args: &Value) -> Result<Vec<PathBuf>, String> {
    let list = args
        .get("paths")
        .and_then(Value::as_array)
        .ok_or("Missing \"paths\" (a list of strings).")?;
    if list.is_empty() || list.len() > MAX_ENCRYPT_PATHS {
        return Err(format!("Give between 1 and {MAX_ENCRYPT_PATHS} paths."));
    }
    let mut paths = Vec::with_capacity(list.len());
    for raw in list {
        let raw = raw.as_str().ok_or("Each path must be a string.")?;
        let path = existing_path(raw)?;
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    Ok(paths)
}

/// "2.1 MB"
fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1000.0 && unit < UNITS.len() - 1 {
        size /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} bytes")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

/// Header facts as a sentence, or why it isn't readable.
fn describe(path: &Path) -> Result<String, String> {
    let info = inspect(path)
        .map_err(|e| format!("{} can't be read as a Radlock file: {e}.", path.display()))?;
    let kind = match info.kind {
        PayloadKind::File => "a file",
        PayloadKind::Folder => "a folder",
    };
    let yes_no = |b: bool, yes: &str, no: &str| if b { yes } else { no }.to_string();
    Ok(format!(
        "{} is a Radlock file holding {kind}, {}. {} {} {}",
        path.display(),
        human_size(info.size),
        yes_no(info.compressed, "Compressed.", "Not compressed."),
        yes_no(info.recovery, "Has recovery data.", "No recovery data."),
        yes_no(
            info.needs_keyfile,
            "Needs a keyfile as well as the password.",
            "Needs only the password."
        ),
    ))
}

fn tool_inspect(path: &Path) -> Result<String, String> {
    describe(path)
}

fn tool_verify(path: &Path) -> Result<String, String> {
    describe(path)?;
    match open_window("test", &[path.to_path_buf()])? {
        Ended::Done(report) => {
            let repaired = report["repaired_chunks"].as_u64().unwrap_or(0);
            let header_copy = report["used_header_copy"].as_bool().unwrap_or(false);
            if repaired == 0 && !header_copy {
                Ok(format!(
                    "{} is intact: the password works and every part checks out.",
                    path.display()
                ))
            } else {
                Ok(format!(
                    "{} opens, but it's damaged: its recovery data can repair it. {}",
                    path.display(),
                    notes(&report)
                ))
            }
        }
        Ended::Cancelled => Ok("The user closed the Radlock window without testing.".into()),
        Ended::Failed(message) => Err(format!("The test failed: {message}")),
    }
}

fn tool_decrypt(path: &Path) -> Result<String, String> {
    describe(path)?;
    match open_window("decrypt", &[path.to_path_buf()])? {
        Ended::Done(report) => {
            let output = report["output"].as_str().unwrap_or_default();
            let mut text = if report["unlocked"].as_bool().unwrap_or(false) {
                format!(
                    "Decrypted to the folder {output}. It stays unlocked until the user \
                     clicks Close and Encrypt in the Radlock window (or locks the PC)."
                )
            } else {
                format!("Decrypted to {output}.")
            };
            append_notes(&mut text, &report);
            Ok(text)
        }
        Ended::Cancelled => Ok("The user closed the Radlock window without decrypting.".into()),
        Ended::Failed(message) => Err(format!("Decrypting failed: {message}")),
    }
}

fn tool_encrypt(paths: &[PathBuf]) -> Result<String, String> {
    match open_window("encrypt", paths)? {
        Ended::Done(report) => {
            // One item: {output, notes}. Several: {items: [{name, output|error, notes}]}.
            let mut text = if let Some(items) = report["items"].as_array() {
                items
                    .iter()
                    .map(|item| {
                        let name = item["name"].as_str().unwrap_or("?");
                        match item["output"].as_str() {
                            Some(out) => format!("{name}: saved {out}"),
                            None => format!(
                                "{name}: failed: {}",
                                item["error"].as_str().unwrap_or("unknown error")
                            ),
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                format!(
                    "Encrypted. Saved {}.",
                    report["output"].as_str().unwrap_or_default()
                )
            };
            append_notes(&mut text, &report);
            Ok(text)
        }
        Ended::Cancelled => Ok("The user closed the Radlock window without encrypting.".into()),
        Ended::Failed(message) => Err(format!("Encrypting failed: {message}")),
    }
}

fn notes(report: &Value) -> String {
    report["notes"]
        .as_array()
        .map(|n| {
            n.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default()
}

fn append_notes(text: &mut String, report: &Value) {
    let notes = notes(report);
    if !notes.is_empty() {
        text.push(' ');
        text.push_str(&notes);
    }
}

/// How a window ended, from its `--report` file.
enum Ended {
    Done(Value),
    Cancelled,
    Failed(String),
}

/// `radlock-gui`, installed next to this program.
fn gui_exe() -> Result<PathBuf, String> {
    let here = std::env::current_exe().map_err(|e| e.to_string())?;
    let gui = here.with_file_name(format!("radlock-gui{}", std::env::consts::EXE_SUFFIX));
    if gui.exists() {
        Ok(gui)
    } else {
        Err(format!(
            "Radlock's window program isn't installed next to {} (looked for {}).",
            here.display(),
            gui.display()
        ))
    }
}

/// Opens the window the right-click menu would (`verb` and `paths`), and waits until it
/// reports a result: when the job succeeds, or when the window closes. The window may
/// stay open after that (an unlocked folder); it's left running.
fn open_window(verb: &str, paths: &[PathBuf]) -> Result<Ended, String> {
    let gui = gui_exe()?;
    let dir = tempfile::Builder::new()
        .prefix("radlock-mcp-")
        .tempdir()
        .map_err(|e| e.to_string())?;
    let report = dir.path().join("report.json");
    let mut child = Command::new(&gui)
        .arg(verb)
        .args(paths)
        .arg("--report")
        .arg(&report)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Couldn't open the Radlock window: {e}"))?;
    loop {
        if let Some(ended) = read_report(&report) {
            return Ok(ended);
        }
        if let Ok(Some(_)) = child.try_wait() {
            // It may have written the report just before exiting.
            return Ok(read_report(&report).unwrap_or(Ended::Cancelled));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn read_report(path: &Path) -> Option<Ended> {
    let value: Value = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    Some(match value["status"].as_str() {
        Some("done") => Ended::Done(value),
        Some("failed") => Ended::Failed(
            value["message"]
                .as_str()
                .unwrap_or("unknown error")
                .to_string(),
        ),
        _ => Ended::Cancelled,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_agrees_on_a_version() {
        let r = handle(
            json!(1),
            "initialize",
            &json!({ "protocolVersion": "2025-06-18" }),
        );
        assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
        let r = handle(
            json!(1),
            "initialize",
            &json!({ "protocolVersion": "1999-01-01" }),
        );
        assert_eq!(r["result"]["protocolVersion"], PROTOCOL_VERSIONS[0]);
        assert_eq!(r["result"]["capabilities"], json!({ "tools": {} }));
    }

    #[test]
    fn unknown_methods_and_tools_are_errors() {
        assert_eq!(
            handle(json!(2), "resources/list", &json!({}))["error"]["code"],
            METHOD_NOT_FOUND
        );
        let r = call_tool(json!(3), &json!({ "name": "passphrase", "arguments": {} }));
        assert_eq!(r["error"]["code"], INVALID_PARAMS);
    }

    #[test]
    fn bad_paths_are_tool_errors() {
        let call = |args| call_tool(json!(4), &json!({ "name": "decrypt", "arguments": args }));
        for args in [
            json!({}),
            json!({ "path": "" }),
            json!({ "path": "relative.radlock" }),
        ] {
            assert_eq!(call(args)["result"]["isError"], true);
        }
        let r = call_tool(
            json!(5),
            &json!({ "name": "encrypt", "arguments": { "paths": [] } }),
        );
        assert_eq!(r["result"]["isError"], true);
    }

    #[test]
    fn reports_map_to_outcomes() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("r.json");
        assert!(read_report(&p).is_none(), "no file yet");
        std::fs::write(&p, "{\"status\": \"do").unwrap();
        assert!(read_report(&p).is_none(), "half-written");
        std::fs::write(&p, r#"{"status":"failed","message":"Wrong password"}"#).unwrap();
        assert!(matches!(read_report(&p), Some(Ended::Failed(m)) if m == "Wrong password"));
        std::fs::write(&p, r#"{"status":"cancelled"}"#).unwrap();
        assert!(matches!(read_report(&p), Some(Ended::Cancelled)));
        std::fs::write(&p, r#"{"status":"done","output":"C:\\x"}"#).unwrap();
        assert!(matches!(read_report(&p), Some(Ended::Done(_))));
    }

    #[test]
    fn sizes() {
        assert_eq!(human_size(12), "12 bytes");
        assert_eq!(human_size(2_100_000), "2.1 MB");
    }
}
