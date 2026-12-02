//! `radlock mcp`, driven over stdio like an MCP client would.

use radlock::{encrypt_path, Compression, Credentials, EncryptOptions, KdfParams};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

struct Server {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Server {
    fn start() -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_radlock"))
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn send(&mut self, msg: Value) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
    }

    fn recv(&mut self) -> Value {
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("bad line {line:?}: {e}"))
    }

    fn request(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send(json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        let reply = self.recv();
        assert_eq!(reply["id"], id);
        reply
    }

    fn call(&mut self, id: u64, tool: &str, args: Value) -> Value {
        self.request(id, "tools/call", json!({ "name": tool, "arguments": args }))["result"].clone()
    }

    /// Closes stdin; the server should then exit cleanly.
    fn finish(mut self) {
        drop(self.stdin.take());
        assert!(self.child.wait().unwrap().success());
    }
}

fn text(result: &Value) -> &str {
    result["content"][0]["text"].as_str().unwrap()
}

#[test]
fn handshake_list_and_inspect() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("notes.txt");
    std::fs::write(&plain, "hello ".repeat(1000)).unwrap();
    let enc = dir.path().join("notes.txt.radlock");
    let opts = EncryptOptions {
        kdf: KdfParams {
            mem_kib: 64,
            iterations: 1,
            parallelism: 1,
        },
        recovery: true,
        compression: Compression::Auto,
        ..Default::default()
    };
    encrypt_path(&plain, Some(&enc), &Credentials::password(b"pw"), &opts).unwrap();

    let mut s = Server::start();
    let init = s.request(
        1,
        "initialize",
        json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "0" },
        }),
    );
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init["result"]["serverInfo"]["name"], "radlock");
    // A notification gets no reply: the next line answers the ping.
    s.send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
    assert_eq!(s.request(2, "ping", json!({}))["result"], json!({}));

    let tools = s.request(3, "tools/list", json!({}))["result"]["tools"].clone();
    let names: Vec<_> = tools
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["inspect", "verify", "encrypt", "decrypt"]);

    let r = s.call(4, "inspect", json!({ "path": enc.to_str().unwrap() }));
    assert_eq!(r["isError"], false);
    let t = text(&r);
    assert!(t.contains("holding a file"), "{t}");
    assert!(t.contains("Compressed."), "{t}");
    assert!(t.contains("Has recovery data."), "{t}");
    assert!(t.contains("Needs only the password."), "{t}");

    // Not a Radlock file: an error, and no window is opened for it.
    for tool in ["inspect", "verify", "decrypt"] {
        let r = s.call(5, tool, json!({ "path": plain.to_str().unwrap() }));
        assert_eq!(r["isError"], true, "{tool}");
        assert!(
            text(&r).contains("can't be read as a Radlock file"),
            "{tool}"
        );
    }
    let missing = dir.path().join("missing.radlock");
    let r = s.call(
        6,
        "encrypt",
        json!({ "paths": [missing.to_str().unwrap()] }),
    );
    assert_eq!(r["isError"], true);

    let reply = s.request(7, "no/such/method", json!({}));
    assert_eq!(reply["error"]["code"], -32601);
    s.send(json!("not an object"));
    assert_eq!(s.recv()["error"]["code"], -32600);
    s.finish();
}

#[test]
fn no_tool_asks_for_or_mentions_a_secret_field() {
    let mut s = Server::start();
    let tools = s.request(1, "tools/list", json!({}))["result"]["tools"].clone();
    s.finish();
    for tool in tools.as_array().unwrap() {
        let props = tool["inputSchema"]["properties"].as_object().unwrap();
        for field in props.keys() {
            let f = field.to_lowercase();
            for secret in ["password", "passphrase", "keyfile", "key", "secret"] {
                assert!(!f.contains(secret), "{}: field {field}", tool["name"]);
            }
        }
    }
}
