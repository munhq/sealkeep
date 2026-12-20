//! End-to-end tests of the binary. Run with `cargo test --features test-store`: the
//! keyring is then a file in a temporary folder.

#![cfg(all(feature = "test-store", unix))]

use assert_cmd::Command;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};

const SECRET: &str = "sk-test-0123456789abcdef";

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }

    fn cmd(&self) -> Command {
        let mut c = Command::cargo_bin("sealkeep").unwrap();
        c.env("SEALKEEP_TEST_KEYRING_FILE", self.path("keyring.ron"))
            .env("SEALKEEP_CONFIG", self.path("config.toml"))
            .env("SEALKEEP_AUDIT_LOG", self.path("audit.jsonl"))
            .env("XDG_RUNTIME_DIR", self.dir.path())
            .current_dir(self.dir.path());
        c
    }

    fn set(&self, name: &str, value: &str) {
        self.cmd()
            .args(["set", name, "--stdin", "-d", "a test key"])
            .write_stdin(format!("{value}\n"))
            .assert()
            .success();
    }

    fn audit(&self) -> String {
        std::fs::read_to_string(self.path("audit.jsonl")).unwrap_or_default()
    }

    /// The socket folder of the agent: `$XDG_RUNTIME_DIR/sealkeep`.
    fn agent_dir(&self) -> PathBuf {
        self.path("sealkeep")
    }

    fn agent_socket(&self) -> PathBuf {
        self.agent_dir().join("agent.sock")
    }

    /// Start `sealkeep agent` for the environment of this test.
    fn start_agent(&self) -> std::process::Child {
        std::process::Command::new(assert_cmd::cargo::cargo_bin("sealkeep"))
            .arg("agent")
            .env("SEALKEEP_TEST_KEYRING_FILE", self.path("keyring.ron"))
            .env("SEALKEEP_CONFIG", self.path("config.toml"))
            .env("SEALKEEP_AUDIT_LOG", self.path("audit.jsonl"))
            .env("XDG_RUNTIME_DIR", self.dir.path())
            // The agent reads the fake Vault of a test with this token; the other tests
            // have no vault store and ignore it.
            .env("VAULT_TOKEN", "test-token")
            .current_dir(self.dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    /// Wait until the agent listens. A test fails rather than hangs when it does not.
    fn wait_for_agent(&self) -> PathBuf {
        let path = self.agent_socket();
        for _ in 0..500 {
            if std::os::unix::net::UnixStream::connect(&path).is_ok() {
                return path;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        panic!("the agent did not listen on {}", path.display());
    }
}

/// Send one line of JSON to the agent and read one line back.
fn agent_request(socket: &Path, request: Value) -> Value {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(socket).unwrap();
    stream.write_all(format!("{request}\n").as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}

/// Wait until the agent reports a completed load with at least `values` values.
fn wait_for_values(socket: &Path, values: usize) -> Value {
    for _ in 0..500 {
        let reply = agent_request(socket, json!({"cmd": "status"}));
        let status = &reply["status"];
        if status["loading"] == false && status["values"].as_u64().unwrap_or(0) >= values as u64 {
            return status.clone();
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    panic!("the agent did not load {values} values");
}

/// Stop an agent that a hook started, so a test leaves no process behind. The folder of a
/// test is private, so the agent of the test is the only one on this socket.
impl Drop for Env {
    fn drop(&mut self) {
        let socket = self.agent_socket();
        let marker = self.agent_dir().join("agent.start");
        if !socket.exists() && !marker.exists() {
            return;
        }
        // A hook starts the agent in the background; the socket can appear a moment later.
        for _ in 0..250 {
            if socket.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        if !socket.exists() {
            return;
        }
        let _ = std::os::unix::net::UnixStream::connect(&socket).map(|mut s| {
            let _ = s.write_all(b"{\"cmd\":\"stop\"}\n");
            let _ = s.flush();
        });
        for _ in 0..250 {
            if !socket.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

fn stdout(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn set_list_and_run_with_redaction() {
    let env = Env::new();
    env.set("API_KEY", SECRET);

    let out = env.cmd().args(["list", "--json"]).output().unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["secrets"][0]["name"], "API_KEY");
    assert_eq!(v["secrets"][0]["description"], "a test key");
    assert!(!stdout(&out).contains(SECRET));

    let out = env
        .cmd()
        .args([
            "run",
            "API_KEY",
            "--",
            "sh",
            "-c",
            "echo raw=$API_KEY; printf %s \"$API_KEY\" | base64; echo err=$API_KEY >&2; exit 7",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(7));
    let o = stdout(&out);
    let e = String::from_utf8_lossy(&out.stderr);
    assert!(o.contains("raw=[sealkeep:API_KEY]"), "{o}");
    assert_eq!(o.matches("[sealkeep:API_KEY]").count(), 2, "{o}");
    assert!(e.contains("err=[sealkeep:API_KEY]"), "{e}");
    assert!(!o.contains(SECRET) && !e.contains(SECRET));

    let audit = env.audit();
    assert!(audit.contains("\"action\":\"run\""));
    assert!(audit.contains("local:API_KEY"));
    assert!(!audit.contains(SECRET));
}

#[test]
fn env_mapping_and_missing_names() {
    let env = Env::new();
    env.set("GH_PAT", SECRET);
    let out = env
        .cmd()
        .args([
            "run",
            "-e",
            "GITHUB_TOKEN=local:GH_PAT",
            "--",
            "sh",
            "-c",
            "test \"$GITHUB_TOKEN\" = \"$EXPECT\" && echo same",
        ])
        .env("EXPECT", SECRET)
        .output()
        .unwrap();
    assert!(stdout(&out).contains("same"), "{out:?}");

    env.cmd()
        .args(["run", "NOT_THERE", "--", "true"])
        .assert()
        .failure()
        .stderr(predicates::str::contains(
            "no store has a secret `NOT_THERE`",
        ));
}

#[test]
fn get_refuses_without_a_terminal() {
    let env = Env::new();
    env.set("API_KEY", SECRET);
    let out = env.cmd().args(["get", "API_KEY"]).output().unwrap();
    assert!(!out.status.success());
    assert!(!stdout(&out).contains(SECRET));
    assert!(String::from_utf8_lossy(&out.stderr).contains("only at a terminal"));
}

#[test]
fn dotenv_file_is_redacted_and_removed() {
    let env = Env::new();
    env.set("ADMIN_PASSWORD", SECRET);
    let out = env
        .cmd()
        .args([
            "run",
            "--dotenv",
            "ADMIN_PASSWORD",
            "--",
            "sh",
            "-c",
            "cat \"$0\"; echo path=$0",
            "{dotenv}",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let o = stdout(&out);
    assert!(
        o.contains("ADMIN_PASSWORD='[sealkeep:ADMIN_PASSWORD]'"),
        "{o}"
    );
    let path = o.lines().find_map(|l| l.strip_prefix("path=")).unwrap();
    assert!(!Path::new(path).exists(), "the dotenv file was not removed");

    env.cmd()
        .args(["run", "--dotenv", "ADMIN_PASSWORD", "--", "true"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("{dotenv}"));
}

#[test]
fn import_into_a_folder_prints_names_only() {
    let env = Env::new();
    std::fs::write(
        env.path("app.env"),
        format!("OPENROUTER_API_KEY={SECRET}\nlower_case=x1234\nEMPTY=\nDB_URL=\"postgres://u:p@h/db\"\n"),
    )
    .unwrap();
    let out = env
        .cmd()
        .args(["import", "app.env", "--to", "personal/example-app/dev"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let e = String::from_utf8_lossy(&out.stderr);
    assert!(e.contains("Stored 3 secrets"), "{e}");
    assert!(e.contains("personal/example-app/dev/OPENROUTER_API_KEY"));
    assert!(e.contains("personal/example-app/dev/LOWER_CASE"));
    assert!(e.contains("skipped EMPTY"));
    assert!(!e.contains(SECRET) && !stdout(&out).contains(SECRET));

    // A second import of the same file changes nothing.
    let out = env
        .cmd()
        .args(["import", "app.env", "--to", "personal/example-app/dev"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("Stored 0 secrets (3 were the same)"));

    let out = env
        .cmd()
        .args(["list", "personal/example-app"])
        .output()
        .unwrap();
    assert!(stdout(&out).contains("personal/example-app/dev/DB_URL"));
}

#[test]
fn shared_values_are_stored_once_with_aliases() {
    let env = Env::new();
    std::fs::write(
        env.path("a.env"),
        format!("STRIPE_KEY={SECRET}\nPORT=3000\n"),
    )
    .unwrap();
    std::fs::write(env.path("b.env"), format!("STRIPE_SECRET={SECRET}\n")).unwrap();
    for (file, folder, key) in [
        ("a.env", "personal/app-a/dev", "STRIPE_KEY"),
        ("b.env", "personal/app-b/dev", "STRIPE_SECRET"),
    ] {
        env.cmd()
            .args([
                "import",
                file,
                "--to",
                folder,
                "--map",
                &format!("{key}=shared/stripe/test/SECRET_KEY"),
            ])
            .assert()
            .success();
    }
    let out = env.cmd().args(["list", "--json"]).output().unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let names: Vec<&str> = v["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"shared/stripe/test/SECRET_KEY"),
        "{names:?}"
    );
    assert!(
        names.contains(&"personal/app-a/dev/STRIPE_KEY"),
        "{names:?}"
    );
    assert!(
        names.contains(&"personal/app-b/dev/STRIPE_SECRET"),
        "{names:?}"
    );
    // One stored value, two aliases.
    let stored = v["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["store"] == "local")
        .count();
    assert_eq!(stored, 2, "{v}");

    // A folder run gives the alias value under the alias key.
    let out = env
        .cmd()
        .args([
            "run",
            "--all",
            "personal/app-a/dev",
            "--",
            "sh",
            "-c",
            "echo k=$STRIPE_KEY p=$PORT",
        ])
        .output()
        .unwrap();
    assert_eq!(
        stdout(&out).trim(),
        "k=[sealkeep:personal/app-a/dev/STRIPE_KEY] p=3000",
        "{out:?}"
    );

    // A different value for the shared name is refused.
    std::fs::write(env.path("c.env"), "STRIPE_KEY=sk-other-value-123\n").unwrap();
    env.cmd()
        .args([
            "import",
            "c.env",
            "--to",
            "personal/app-c/dev",
            "--map",
            "STRIPE_KEY=shared/stripe/test/SECRET_KEY",
        ])
        .assert()
        .failure()
        .stderr(predicates::str::contains("already has a different value"));
}

#[test]
fn folder_runs_refuse_two_secrets_for_one_variable() {
    let env = Env::new();
    env.set("personal/app/dev/DATABASE_URL", SECRET);
    env.set(
        "personal/app/prod/DATABASE_URL",
        "postgres://prod-value-123",
    );
    env.cmd()
        .args(["run", "--all", "personal/app", "--recursive", "--", "true"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("both set DATABASE_URL"));
    // Without --recursive, a folder is one level, as a .env file is.
    env.cmd()
        .args(["run", "--all", "personal/app", "--", "true"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("has no secret"));
    let out = env
        .cmd()
        .args([
            "run",
            "--all",
            "personal/app/dev",
            "--",
            "sh",
            "-c",
            "echo $DATABASE_URL",
        ])
        .output()
        .unwrap();
    assert_eq!(
        stdout(&out).trim(),
        "[sealkeep:personal/app/dev/DATABASE_URL]"
    );
}

#[test]
fn ini_files_keep_their_sections() {
    let env = Env::new();
    std::fs::write(
        env.path("ovh.conf"),
        format!("[default]\nendpoint=ovh-eu\n\n[ovh-eu]\napplication_key={SECRET}\napplication_secret=as-0123456789\n"),
    )
    .unwrap();
    let out = env
        .cmd()
        .args(["import", "ovh.conf", "--to", "work/ovh"])
        .output()
        .unwrap();
    let e = String::from_utf8_lossy(&out.stderr);
    assert!(e.contains("work/ovh/default/ENDPOINT"), "{e}");
    assert!(e.contains("work/ovh/ovh-eu/APPLICATION_KEY"), "{e}");
    assert!(!e.contains(SECRET));
}

#[test]
fn set_from_file_and_scan() {
    let env = Env::new();
    std::fs::write(env.path("gh-token"), format!("{SECRET}\n")).unwrap();
    env.cmd()
        .args(["set", "personal/github/PAT", "--from-file", "gh-token"])
        .assert()
        .success();
    let out = env
        .cmd()
        .args([
            "run",
            "personal/github/PAT",
            "--",
            "sh",
            "-c",
            "printf %s \"$PAT\" | wc -c",
        ])
        .output()
        .unwrap();
    assert_eq!(stdout(&out).trim(), SECRET.len().to_string());

    std::fs::create_dir_all(env.path("proj")).unwrap();
    std::fs::write(env.path("proj/.env"), format!("A_KEY={SECRET}\nPORT=1\n")).unwrap();
    std::fs::write(env.path("other.env"), format!("B_TOKEN={SECRET}\n")).unwrap();
    let out = env.cmd().args(["scan", ".", "--json"]).output().unwrap();
    let text = stdout(&out);
    assert!(!text.contains(SECRET), "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["groups"].as_array().unwrap().len(), 1, "{v}");
    assert!(v["other_files"].to_string().contains("gh-token"), "{v}");
}

#[test]
fn mv_keeps_the_value_and_moves_aliases() {
    let env = Env::new();
    env.set("personal/x/OLD_KEY", SECRET);
    env.cmd()
        .args([
            "alias",
            "add",
            "personal/app/dev/OLD_KEY",
            "personal/x/OLD_KEY",
        ])
        .assert()
        .success();
    env.cmd()
        .args(["mv", "personal/x/OLD_KEY", "shared/x/NEW_KEY"])
        .assert()
        .success();
    let out = env
        .cmd()
        .args([
            "run",
            "personal/app/dev/OLD_KEY",
            "--",
            "sh",
            "-c",
            "test \"$OLD_KEY\" = \"$EXPECT\" && echo same",
        ])
        .env("EXPECT", SECRET)
        .output()
        .unwrap();
    assert_eq!(stdout(&out).trim(), "same", "{out:?}");
    env.cmd()
        .args(["run", "personal/x/OLD_KEY", "--", "true"])
        .assert()
        .failure();
}

#[test]
fn rm_removes_from_the_store_and_the_index() {
    let env = Env::new();
    env.set("API_KEY", SECRET);
    env.cmd().args(["rm", "API_KEY"]).assert().success();
    let out = env.cmd().args(["list", "--json"]).output().unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["secrets"].as_array().unwrap().len(), 0);
    env.cmd().args(["rm", "API_KEY"]).assert().failure();
}

#[test]
fn guard_hook_formats() {
    let env = Env::new();
    env.cmd()
        .args(["guard", "--client", "claude"])
        .write_stdin(
            json!({"tool_name": "Bash", "tool_input": {"command": "sealkeep get API_KEY"}})
                .to_string(),
        )
        .assert()
        .code(2)
        .stderr(predicates::str::contains("sealkeep run"));
    env.cmd()
        .args(["guard", "--client", "claude"])
        .write_stdin(
            json!({"tool_name": "Bash", "tool_input": {"command": "kubectl -n cert-manager get secret cloudflare-api-token -o jsonpath='{.data.api-token}'"}})
                .to_string(),
        )
        .assert()
        .code(2)
        .stderr(predicates::str::contains("kubectl get secret"))
        .stderr(predicates::str::contains("sealkeep set"));
    env.cmd()
        .args(["guard", "--client", "claude"])
        .write_stdin(json!({"tool_name": "Bash", "tool_input": {"command": "ls"}}).to_string())
        .assert()
        .code(0);
    let out = env
        .cmd()
        .args(["guard", "--client", "cursor"])
        .write_stdin(json!({"command": "cat .env"}).to_string())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["permission"], "deny");
}

#[test]
fn guard_checks_its_built_in_rules() {
    let env = Env::new();
    env.cmd().args(["guard", "--check"]).assert().success();
}

#[test]
fn guard_after_replaces_a_stored_value_in_the_result() {
    let env = Env::new();
    env.set("API_KEY", SECRET);
    let input = json!({
        "tool_name": "Bash",
        "tool_input": {"command": "env"},
        "tool_response": {"stdout": format!("HOME=/home/user\nAPI_KEY={SECRET}\n"), "stderr": "", "interrupted": false}
    });
    let out = env
        .cmd()
        .args(["guard", "--client", "claude", "--after"])
        .write_stdin(input.to_string())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(!stdout(&out).contains(SECRET));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let h = &v["hookSpecificOutput"];
    assert_eq!(h["hookEventName"], "PostToolUse");
    assert_eq!(
        h["updatedToolOutput"]["stdout"],
        "HOME=/home/user\nAPI_KEY=[sealkeep:API_KEY]\n"
    );
    assert_eq!(h["updatedToolOutput"]["interrupted"], false);
    assert!(
        h["additionalContext"]
            .as_str()
            .unwrap()
            .contains("`API_KEY`")
    );

    let clean = json!({"tool_name": "Bash", "tool_response": {"stdout": "hello\n"}});
    let out = env
        .cmd()
        .args(["guard", "--client", "claude", "--after"])
        .write_stdin(clean.to_string())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
}

// ── The resident redaction agent ────────────────────────────────────────────

fn tool_result(stdout: &str) -> Value {
    json!({
        "tool_name": "Bash",
        "tool_input": {"command": "env"},
        "tool_response": {"stdout": stdout, "stderr": "", "interrupted": false}
    })
}

#[test]
fn agent_redacts_from_its_memory_and_keeps_its_socket_private() {
    use std::os::unix::fs::PermissionsExt;

    let env = Env::new();
    env.set("API_KEY", SECRET);
    let mut child = env.start_agent();
    let socket = env.wait_for_agent();
    let status = wait_for_values(&socket, 1);
    assert_eq!(status["stores"][0]["name"], "local");
    assert!(status["memlock"].is_boolean());

    let dir_mode = std::fs::metadata(env.agent_dir())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let socket_mode = std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(socket_mode, 0o600);

    let reply = agent_request(
        &socket,
        json!({"cmd": "redact", "input": tool_result(&format!("API_KEY={SECRET}\n"))}),
    );
    assert_eq!(reply["ok"], true);
    assert!(!reply.to_string().contains(SECRET));
    assert_eq!(
        reply["output"]["hookSpecificOutput"]["updatedToolOutput"]["stdout"],
        "API_KEY=[sealkeep:API_KEY]\n"
    );

    let reply = agent_request(&socket, json!({"cmd": "stop"}));
    assert_eq!(reply["ok"], true);
    assert!(child.wait().unwrap().success());
}

#[test]
fn agent_reads_a_new_secret_after_a_reload() {
    let env = Env::new();
    env.set("API_KEY", SECRET);
    let mut child = env.start_agent();
    let socket = env.wait_for_agent();
    wait_for_values(&socket, 1);

    let other = "sk-second-0123456789";
    env.set("OTHER_KEY", other);
    // `set` sends a reload request to the agent. The next answer holds the new value.
    let status = wait_for_values(&socket, 2);
    assert_eq!(status["values"], 2);

    let reply = agent_request(
        &socket,
        json!({"cmd": "redact", "input": tool_result(&format!("OTHER_KEY={other}\n"))}),
    );
    assert_eq!(reply["ok"], true);
    assert_eq!(
        reply["output"]["hookSpecificOutput"]["updatedToolOutput"]["stdout"],
        "OTHER_KEY=[sealkeep:OTHER_KEY]\n"
    );
    assert!(!reply.to_string().contains(other));

    // An explicit reload request gives the status after the load.
    let reply = agent_request(&socket, json!({"cmd": "reload"}));
    assert_eq!(reply["ok"], true);
    assert_eq!(reply["status"]["values"], 2);

    let _ = agent_request(&socket, json!({"cmd": "stop"}));
    let _ = child.wait();
}

#[test]
fn guard_after_redacts_without_an_agent_and_starts_it_for_the_next_call() {
    let env = Env::new();
    env.set("API_KEY", SECRET);
    let input = tool_result(&format!("API_KEY={SECRET}\n")).to_string();

    let out = env
        .cmd()
        .args(["guard", "--client", "claude", "--after"])
        .write_stdin(input.clone())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(!stdout(&out).contains(SECRET));
    assert!(stdout(&out).contains("[sealkeep:API_KEY]"));

    // The hook started the agent in the background for the next tool result.
    let socket = env.wait_for_agent();
    wait_for_values(&socket, 1);

    let out = env
        .cmd()
        .args(["guard", "--client", "claude", "--after"])
        .write_stdin(input)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(!stdout(&out).contains(SECRET));
    assert!(stdout(&out).contains("[sealkeep:API_KEY]"));

    let out = env.cmd().arg("doctor").output().unwrap();
    let o = stdout(&out);
    assert!(o.contains("agent: running"), "{o}");
    assert!(o.contains("agent store local"), "{o}");
}

#[test]
fn agent_redacts_a_value_of_each_store() {
    let env = Env::new();
    let local = "local-test-value-123";
    let vault = "vault-test-value-456";
    env.set("LOCAL_KEY", local);

    let state = Arc::new(Mutex::new(std::collections::BTreeMap::new()));
    let url = serve_fake_vault(state);
    env.cmd()
        .args([
            "store",
            "add-vault",
            "vault",
            "--address",
            &url,
            "--auth",
            "token",
        ])
        .assert()
        .success();
    // The value goes to the vault store only, so each store holds its own value.
    env.cmd()
        .args([
            "set",
            "personal/app/VAULT_KEY",
            "--stdin",
            "--store",
            "vault",
        ])
        .env("VAULT_TOKEN", "test-token")
        .write_stdin(format!("{vault}\n"))
        .assert()
        .success();

    let mut child = env.start_agent();
    let socket = env.wait_for_agent();
    let status = wait_for_values(&socket, 2);
    let names: Vec<&str> = status["stores"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"local"), "{status}");
    assert!(names.contains(&"vault"), "{status}");
    for s in status["stores"].as_array().unwrap() {
        assert_eq!(s["secrets"], 1, "{status}");
    }

    let reply = agent_request(
        &socket,
        json!({"cmd": "redact", "input": tool_result(&format!(
            "LOCAL_KEY={local}\nVAULT_KEY={vault}\n"
        ))}),
    );
    assert_eq!(reply["ok"], true);
    assert!(!reply.to_string().contains(local));
    assert!(!reply.to_string().contains(vault));
    assert_eq!(
        reply["output"]["hookSpecificOutput"]["updatedToolOutput"]["stdout"],
        "LOCAL_KEY=[sealkeep:LOCAL_KEY]\nVAULT_KEY=[sealkeep:personal/app/VAULT_KEY]\n"
    );

    let _ = agent_request(&socket, json!({"cmd": "stop"}));
    let _ = child.wait();
}

#[test]
fn agent_answers_a_clean_result_with_no_output() {
    let env = Env::new();
    env.set("API_KEY", SECRET);
    let mut child = env.start_agent();
    let socket = env.wait_for_agent();
    wait_for_values(&socket, 1);
    let reply = agent_request(
        &socket,
        json!({"cmd": "redact", "input": tool_result("hello\n")}),
    );
    assert_eq!(reply["ok"], true);
    assert!(reply.get("output").is_none() || reply["output"].is_null());
    let _ = agent_request(&socket, json!({"cmd": "stop"}));
    let _ = child.wait();
}

#[test]
fn store_and_alias_config_commands() {
    let env = Env::new();
    env.cmd()
        .args([
            "store",
            "add-vault",
            "vault",
            "--address",
            "http://127.0.0.1:{port}",
            "--auth",
            "token",
            "--port-forward",
            "kubectl -n vault port-forward svc/vault {port}:8200",
        ])
        .assert()
        .success();
    let cfg = std::fs::read_to_string(env.path("config.toml")).unwrap();
    assert!(cfg.contains("kind = \"vault\""), "{cfg}");
    assert!(cfg.contains("kind = \"keyring\""), "{cfg}");
    env.cmd()
        .args([
            "store",
            "add-vault",
            "bad",
            "--address",
            "http://vault.example:8200",
            "--auth",
            "token",
        ])
        .assert()
        .failure()
        .stderr(predicates::str::contains("https"));
    env.cmd()
        .args(["store", "remove", "vault"])
        .assert()
        .success();

    env.cmd()
        .args(["alias", "add", "personal/app/dev/X_KEY", "shared/x/X_KEY"])
        .assert()
        .success();
    env.cmd()
        .args(["alias", "add", "shared/x/X_KEY", "shared/y/Y_KEY"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("also an alias"));
    env.cmd()
        .args(["alias", "rm", "personal/app/dev/X_KEY"])
        .assert()
        .success();
}

#[test]
fn run_passes_sigterm_to_the_command_and_waits_for_its_end() {
    // A service manager stops `sealkeep run` with SIGTERM: the command gets it and ends on its own, and sealkeep keeps
    // the redaction of its output until then, and exits with the code of the command.
    // The command says that its trap is set through a FIFO: sealkeep holds back the end of the output by the length of
    // the longest secret minus one, so a short line on stdout does not pass before more output follows.
    let env = Env::new();
    env.set("API_KEY", SECRET);
    let fifo = env.path("ready");
    let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    // SAFETY: mkfifo takes a valid C string of a path in the temporary folder of the test.
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
    let mut child = std::process::Command::new(assert_cmd::cargo::cargo_bin("sealkeep"))
        .args(["run", "API_KEY", "--", "sh", "-c"])
        .arg("trap 'echo drained $API_KEY; exit 0' TERM; echo ready > ready; while :; do sleep 0.1; done")
        .env("SEALKEEP_TEST_KEYRING_FILE", env.path("keyring.ron"))
        .env("SEALKEEP_CONFIG", env.path("config.toml"))
        .env("SEALKEEP_AUDIT_LOG", env.path("audit.jsonl"))
        .env("XDG_RUNTIME_DIR", env.dir.path())
        .current_dir(env.dir.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut out = child.stdout.take().unwrap();
    // The open of the FIFO returns when the command opens it to write: the trap is set then.
    let ready = std::fs::read_to_string(&fifo).unwrap();
    assert_eq!(ready.trim(), "ready");
    // SAFETY: kill takes the pid of the sealkeep process of this test.
    assert_eq!(
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) },
        0
    );
    let mut rest = String::new();
    out.read_to_string(&mut rest).unwrap();
    let status = child.wait().unwrap();
    assert!(
        rest.contains("drained [sealkeep:API_KEY]"),
        "the command drained: {rest:?}"
    );
    assert!(!rest.contains(SECRET), "the value stays redacted: {rest:?}");
    assert_eq!(
        status.code(),
        Some(0),
        "sealkeep exits with the code of the command"
    );
}

// ── MCP ─────────────────────────────────────────────────────────────────────

#[test]
fn mcp_lists_and_runs_with_redaction() {
    let env = Env::new();
    env.set("API_KEY", SECRET);
    let mut child = std::process::Command::new(assert_cmd::cargo::cargo_bin("sealkeep"))
        .arg("mcp")
        .env("SEALKEEP_TEST_KEYRING_FILE", env.path("keyring.ron"))
        .env("SEALKEEP_CONFIG", env.path("config.toml"))
        .env("SEALKEEP_AUDIT_LOG", env.path("audit.jsonl"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut send = |v: Value| {
        stdin.write_all(format!("{v}\n").as_bytes()).unwrap();
        stdin.flush().unwrap();
    };
    let mut recv = || -> Value {
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };

    send(
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}}),
    );
    let init = recv();
    assert_eq!(init["result"]["serverInfo"]["name"], "sealkeep", "{init}");
    send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));

    send(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
    let tools = recv();
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"list_secrets") && names.contains(&"run_with_secrets"),
        "{tools}"
    );
    assert!(!names.iter().any(|n| n.contains("get")), "{names:?}");

    send(
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
        "name": "run_with_secrets",
        "arguments": {"command": ["sh", "-c", "echo k=$API_KEY; exit 3"], "secrets": ["API_KEY"]}}}),
    );
    let r = recv();
    let text = r["result"]["content"][0]["text"].as_str().unwrap();
    let v: Value = serde_json::from_str(text).unwrap();
    assert_eq!(v["exit_code"], 3);
    assert_eq!(v["stdout"], "k=[sealkeep:API_KEY]\n");
    assert!(!r.to_string().contains(SECRET));

    send(
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
        "name": "list_secrets", "arguments": {}}}),
    );
    let r = recv();
    assert!(r.to_string().contains("API_KEY"));
    assert!(!r.to_string().contains(SECRET));

    // The MCP path runs a command without a shell, so it checks the same store reads.
    send(
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
        "name": "run_with_secrets",
        "arguments": {"command": ["kubectl", "get", "secret", "cloudflare-api-token"], "secrets": ["API_KEY"]}}}),
    );
    let r = recv();
    let text = r["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("kubectl get secret"), "{text}");
    assert!(!r.to_string().contains(SECRET));

    drop(stdin);
    let _ = child.wait();
    assert!(env.audit().contains("\"action\":\"mcp_run\""));
}

// ── Vault KV v2, against a local fake ───────────────────────────────────────

#[derive(Default)]
struct KvSecret {
    data: serde_json::Map<String, Value>,
    version: u64,
    custom: serde_json::Map<String, Value>,
}

fn serve_fake_vault(state: Arc<Mutex<std::collections::BTreeMap<String, KvSecret>>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let state = state.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let (mut len, mut token) = (0usize, String::new());
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                    let lower = h.to_ascii_lowercase();
                    if let Some(v) = lower.strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                    if lower.starts_with("x-vault-token:") {
                        token = h["x-vault-token:".len()..].trim().to_string();
                    }
                }
                let mut body = vec![0; len];
                reader.read_exact(&mut body).unwrap();
                let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let (status, reply) = if token != "test-token" {
                    (403, json!({"errors": ["permission denied"]}))
                } else {
                    vault_route(&mut state.lock().unwrap(), &method, &path, &body)
                };
                let text = reply.to_string();
                let resp = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",
                    text.len()
                );
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    addr
}

fn vault_route(
    st: &mut std::collections::BTreeMap<String, KvSecret>,
    method: &str,
    path: &str,
    body: &Value,
) -> (u16, Value) {
    if path == "/v1/auth/token/lookup-self" {
        return (200, json!({"data": {"policies": ["sealkeep"]}}));
    }
    if let Some(p) = path.strip_prefix("/v1/agent/metadata/") {
        if let Some(prefix) = p.strip_suffix("?list=true") {
            let prefix = prefix.trim_end_matches('/');
            let mut keys = std::collections::BTreeSet::new();
            for k in st.keys() {
                let rest = if prefix.is_empty() {
                    Some(k.as_str())
                } else {
                    k.strip_prefix(&format!("{prefix}/"))
                };
                if let Some(rest) = rest {
                    match rest.split_once('/') {
                        Some((dir, _)) => keys.insert(format!("{dir}/")),
                        None => keys.insert(rest.to_string()),
                    };
                }
            }
            if keys.is_empty() {
                return (404, json!({"errors": []}));
            }
            return (200, json!({"data": {"keys": keys}}));
        }
        return match (method, st.get_mut(p)) {
            ("GET", Some(s)) => (
                200,
                json!({"data": {"custom_metadata": s.custom, "updated_time": "2026-10-09T00:00:00Z"}}),
            ),
            ("GET", None) => (404, json!({"errors": []})),
            ("POST", Some(s)) => {
                s.custom = body["custom_metadata"]
                    .as_object()
                    .cloned()
                    .unwrap_or_default();
                (204, Value::Null)
            }
            _ => (400, json!({"errors": ["no secret"]})),
        };
    }
    if let Some(p) = path.strip_prefix("/v1/agent/data/") {
        return match method {
            "GET" => match st.get(p) {
                Some(s) => (
                    200,
                    json!({"data": {"data": s.data, "metadata": {"version": s.version}}}),
                ),
                None => (404, json!({"errors": []})),
            },
            "POST" => {
                let e = st.entry(p.to_string()).or_default();
                if body["options"]["cas"].as_u64() != Some(e.version) {
                    return (
                        400,
                        json!({"errors": ["check-and-set parameter did not match the current version"]}),
                    );
                }
                e.data = body["data"].as_object().cloned().unwrap_or_default();
                e.version += 1;
                (200, json!({"data": {"version": e.version}}))
            }
            _ => (405, json!({"errors": []})),
        };
    }
    (404, json!({"errors": ["no route"]}))
}

#[test]
fn sync_to_vault_and_run_from_it() {
    let env = Env::new();
    let state = Arc::new(Mutex::new(std::collections::BTreeMap::new()));
    let url = serve_fake_vault(state.clone());
    env.set("shared/stripe/test/SECRET_KEY", SECRET);
    env.set("personal/app/dev/DATABASE_URL", "postgres://u:p@h/app-dev");
    env.set("BARE_KEY", "bare-value-123");
    env.cmd()
        .args(["set", "personal/ssh/NO_DESC_PASSPHRASE", "--stdin"])
        .write_stdin("passphrase-with-no-description")
        .assert()
        .success();
    env.cmd()
        .args([
            "store",
            "add-vault",
            "vault",
            "--address",
            &url,
            "--auth",
            "token",
        ])
        .assert()
        .success();

    let out = env
        .cmd()
        .args(["sync", "--from", "local", "--to", "vault"])
        .env("VAULT_TOKEN", "test-token")
        .output()
        .unwrap();
    let e = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{e}");
    assert!(e.contains("Copied 3 secrets"), "{e}");
    assert!(
        e.contains("skipped BARE_KEY (the vault store needs a folder)"),
        "{e}"
    );
    assert!(!e.contains(SECRET));
    {
        let st = state.lock().unwrap();
        assert_eq!(st["shared/stripe/test"].data["SECRET_KEY"], SECRET);
        assert!(st["shared/stripe/test"].custom.contains_key("SECRET_KEY"));
    }

    let out = env
        .cmd()
        .args(["sync", "--from", "local", "--to", "vault"])
        .env("VAULT_TOKEN", "test-token")
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("Copied 0 secrets from local to vault; 3 were the same")
    );

    let out = env
        .cmd()
        .args(["list", "--store", "vault", "--json"])
        .env("VAULT_TOKEN", "test-token")
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["secrets"].as_array().unwrap().len(), 3, "{v}");
    let no_desc = v["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "personal/ssh/NO_DESC_PASSPHRASE")
        .unwrap();
    assert!(no_desc.get("description").is_none(), "{no_desc}");

    let out = env
        .cmd()
        .args([
            "run",
            "vault:shared/stripe/test/SECRET_KEY",
            "--",
            "sh",
            "-c",
            "echo $SECRET_KEY",
        ])
        .env("VAULT_TOKEN", "test-token")
        .output()
        .unwrap();
    assert_eq!(
        stdout(&out).trim(),
        "[sealkeep:shared/stripe/test/SECRET_KEY]",
        "{out:?}"
    );

    // With two stores, `set` writes to both.
    let out = env
        .cmd()
        .args(["set", "shared/new/X_KEY", "--stdin"])
        .write_stdin("value-in-both-stores")
        .env("VAULT_TOKEN", "test-token")
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Stored shared/new/X_KEY in local, vault"),
        "{out:?}"
    );
    assert_eq!(
        state.lock().unwrap()["shared/new"].data["X_KEY"],
        "value-in-both-stores"
    );
    // A bare name has no folder, so it goes to the keyring only.
    let out = env
        .cmd()
        .args(["set", "BARE_TWO", "--stdin"])
        .write_stdin("bare-value-456")
        .env("VAULT_TOKEN", "test-token")
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Stored BARE_TWO in local."),
        "{out:?}"
    );

    env.cmd()
        .args(["list", "--store", "vault"])
        .env("VAULT_TOKEN", "wrong")
        .assert()
        .failure()
        .stderr(predicates::str::contains("permission denied"));
}

// ── SSH keys ────────────────────────────────────────────────────────────────

#[test]
fn ssh_load_adds_a_key_with_its_passphrase_and_askpass_answers_ssh_add_only() {
    let env = Env::new();
    let key = env.path("id_test");
    let pass = "correct horse battery staple 42";
    let ok = std::process::Command::new("ssh-keygen")
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            pass,
            "-C",
            "sealkeep-test",
            "-f",
        ])
        .arg(&key)
        .status()
        .unwrap();
    assert!(ok.success());
    let sock = env.path("agent.sock");
    let mut agent = std::process::Command::new("ssh-agent")
        .args(["-D", "-a"])
        .arg(&sock)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    env.set("personal/ssh/TEST_PASSPHRASE", pass);
    env.cmd()
        .args([
            "ssh-add",
            key.to_str().unwrap(),
            "--passphrase",
            "personal/ssh/TEST_PASSPHRASE",
            "--agent",
        ])
        .arg(&sock)
        .assert()
        .success();
    let out = env.cmd().arg("ssh-load").output().unwrap();
    let e = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{e}");
    assert!(e.contains("added to"), "{e}");
    let listed = std::process::Command::new("ssh-add")
        .arg("-l")
        .env("SSH_AUTH_SOCK", &sock)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&listed.stdout).contains("sealkeep-test"));

    // A second run finds the key in the agent.
    let out = env.cmd().arg("ssh-load").output().unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("already in the agent"));

    // The askpass step does not answer a process that is not ssh-add.
    let out = env
        .cmd()
        .env("SEALKEEP_ASKPASS_TOKEN", "a".repeat(48))
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!stdout(&out).contains(pass));
    assert!(!env.audit().contains(pass));

    let _ = agent.kill();
    let _ = agent.wait();
}

// ── Vendor stores, against a fake of each CLI ───────────────────────────────

struct Fake {
    path: String,
    state: PathBuf,
    argv: PathBuf,
}

fn fake_vendors(env: &Env) -> Fake {
    let bin = env.path("fakebin");
    std::fs::create_dir_all(&bin).unwrap();
    // The manifest folder is read at run time: cargo and the runner of Buck2 both set it to an absolute path, and the symlinks below
    // are read from another folder.
    let manifest = std::env::var("CARGO_MANIFEST_DIR")
        .expect("the runner of the test sets CARGO_MANIFEST_DIR");
    let script = std::path::Path::new(&manifest).join("tests/fakes/fakecli.py");
    for name in ["aws", "gcloud", "az", "op", "bw"] {
        std::os::unix::fs::symlink(&script, bin.join(name)).unwrap();
    }
    Fake {
        path: format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
        state: env.path("fake-state.json"),
        argv: env.path("fake-argv.log"),
    }
}

impl Fake {
    fn apply(&self, cmd: &mut Command) {
        cmd.env("PATH", &self.path)
            .env("FAKE_STATE", &self.state)
            .env("FAKE_ARGV_LOG", &self.argv)
            .env("BW_SESSION", "test-session");
    }
}

fn vendor_round_trip(kind_args: &[&str], store: &str) {
    let env = Env::new();
    let fake = fake_vendors(&env);
    let run = |args: &[&str], stdin: Option<&str>| {
        let mut c = env.cmd();
        fake.apply(&mut c);
        c.args(args);
        if let Some(s) = stdin {
            c.write_stdin(s.to_string());
        }
        c.output().unwrap()
    };
    let out = run(&[&["store"], kind_args].concat(), None);
    assert!(out.status.success(), "{out:?}");

    // `set` writes to the keyring and to the vendor store.
    let out = run(
        &[
            "set",
            "shared/stripe/test/SECRET_KEY",
            "--stdin",
            "-d",
            "stripe test",
        ],
        Some(SECRET),
    );
    let e = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(e.contains(&format!("in local, {store}")), "{e}");
    let out = run(
        &["set", "shared/stripe/test/WEBHOOK_SECRET", "--stdin"],
        Some("whsec-0123456789abcdef"),
    );
    assert!(out.status.success(), "{out:?}");

    let out = run(&["list", "--store", store, "--json"], None);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    let names: Vec<String> = v["secrets"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|i| i["name"].as_str().unwrap().to_string())
                .collect()
        })
        .unwrap_or_default();
    assert!(
        names.contains(&"shared/stripe/test/SECRET_KEY".to_string()),
        "{store}: {out:?}"
    );
    assert!(
        names.contains(&"shared/stripe/test/WEBHOOK_SECRET".to_string()),
        "{store}: {names:?}"
    );

    let out = run(
        &[
            "run",
            &format!("{store}:shared/stripe/test/SECRET_KEY"),
            "--",
            "sh",
            "-c",
            "test \"$SECRET_KEY\" = \"$EXPECT\" && echo same",
        ],
        None,
    );
    let _ = out;
    let mut c = env.cmd();
    fake.apply(&mut c);
    let out = c
        .args([
            "run",
            &format!("{store}:shared/stripe/test/SECRET_KEY"),
            "--",
            "sh",
            "-c",
            "test \"$SECRET_KEY\" = \"$EXPECT\" && echo same",
        ])
        .env("EXPECT", SECRET)
        .output()
        .unwrap();
    assert_eq!(stdout(&out).trim(), "same", "{store}: {out:?}");

    // Replace a value, remove one, and set it again (Azure recovers the deleted secret).
    let out = run(
        &[
            "set",
            "shared/stripe/test/SECRET_KEY",
            "--stdin",
            "--store",
            store,
        ],
        Some("sk-test-replaced-0123456789"),
    );
    assert!(out.status.success(), "{out:?}");
    let out = run(
        &["rm", "shared/stripe/test/WEBHOOK_SECRET", "--store", store],
        None,
    );
    assert!(out.status.success(), "{out:?}");
    let out = run(
        &[
            "set",
            "shared/stripe/test/WEBHOOK_SECRET",
            "--stdin",
            "--store",
            store,
        ],
        Some("whsec-again-0123456789"),
    );
    assert!(out.status.success(), "{store}: {out:?}");
    let mut c = env.cmd();
    fake.apply(&mut c);
    let out = c
        .args([
            "run",
            &format!("{store}:shared/stripe/test/WEBHOOK_SECRET"),
            "--",
            "sh",
            "-c",
            "test \"$WEBHOOK_SECRET\" = whsec-again-0123456789 && echo same",
        ])
        .output()
        .unwrap();
    assert_eq!(stdout(&out).trim(), "same", "{store}: {out:?}");

    // `sync` from the keyring finds the vendor store up to date for the names it holds.
    let out = run(
        &[
            "sync",
            "--from",
            "local",
            "--to",
            store,
            "--folder",
            "shared/stripe",
        ],
        None,
    );
    assert!(out.status.success(), "{out:?}");

    // No value was ever in the arguments of a vendor command.
    let log = std::fs::read_to_string(&fake.argv).unwrap();
    for v in [
        SECRET,
        "whsec-0123456789abcdef",
        "sk-test-replaced-0123456789",
        "whsec-again-0123456789",
    ] {
        assert!(
            !log.contains(v),
            "{store}: a value is in the arguments:\n{log}"
        );
    }
    assert!(log.lines().count() > 5, "{store}: {log}");
}

#[test]
fn aws_store() {
    vendor_round_trip(&["add-aws", "aws", "--region", "eu-west-1"], "aws");
}

#[test]
fn gcp_store() {
    vendor_round_trip(&["add-gcp", "gcp", "--project", "acme-test"], "gcp");
}

#[test]
fn azure_store() {
    vendor_round_trip(&["add-azure", "azure", "--vault", "acme-kv"], "azure");
}

#[test]
fn onepassword_store() {
    vendor_round_trip(&["add-1password", "op", "--vault", "Engineering"], "op");
}

#[test]
fn bitwarden_store() {
    vendor_round_trip(&["add-bitwarden", "bw"], "bw");
}

#[test]
fn bitwarden_store_says_how_to_unlock() {
    let env = Env::new();
    let fake = fake_vendors(&env);
    let mut c = env.cmd();
    fake.apply(&mut c);
    c.args(["store", "add-bitwarden", "bw"]).assert().success();
    let mut c = env.cmd();
    fake.apply(&mut c);
    c.env_remove("BW_SESSION")
        .args(["list", "--store", "bw"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("bw unlock --raw"));
}

/// The real `aws` CLI against LocalStack. Runs when SEALKEEP_TEST_LOCALSTACK is set to
/// the endpoint, for example http://127.0.0.1:4566.
#[test]
fn aws_store_against_localstack() {
    let Ok(endpoint) = std::env::var("SEALKEEP_TEST_LOCALSTACK") else {
        return;
    };
    let env = Env::new();
    let aws_env = [
        ("AWS_ACCESS_KEY_ID", "test"),
        ("AWS_SECRET_ACCESS_KEY", "test"),
        ("AWS_DEFAULT_REGION", "us-east-1"),
    ];
    let cmd = |args: &[&str], stdin: Option<&str>| {
        let mut c = env.cmd();
        for (k, v) in aws_env {
            c.env(k, v);
        }
        c.args(args);
        if let Some(s) = stdin {
            c.write_stdin(s.to_string());
        }
        c.output().unwrap()
    };
    let prefix = format!("sealkeep-test-{}/", std::process::id());
    let out = cmd(
        &[
            "store",
            "add-aws",
            "aws",
            "--prefix",
            &prefix,
            "--endpoint-url",
            &endpoint,
        ],
        None,
    );
    assert!(out.status.success(), "{out:?}");
    let out = cmd(
        &["set", "shared/x/API_KEY", "--stdin", "--store", "aws"],
        Some(SECRET),
    );
    assert!(out.status.success(), "{out:?}");
    let out = cmd(
        &["set", "shared/x/OTHER_KEY", "--stdin", "--store", "aws"],
        Some("other-value-0123456789"),
    );
    assert!(out.status.success(), "{out:?}");
    let out = cmd(&["list", "--store", "aws", "--json"], None);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["secrets"].as_array().unwrap().len(), 2, "{v}");
    let mut c = env.cmd();
    for (k, v) in aws_env {
        c.env(k, v);
    }
    let out = c
        .args([
            "run",
            "aws:shared/x/API_KEY",
            "--",
            "sh",
            "-c",
            "test \"$API_KEY\" = \"$EXPECT\" && echo same",
        ])
        .env("EXPECT", SECRET)
        .output()
        .unwrap();
    assert_eq!(stdout(&out).trim(), "same", "{out:?}");
    let out = cmd(&["rm", "shared/x/OTHER_KEY", "--store", "aws"], None);
    assert!(out.status.success(), "{out:?}");
    let out = cmd(&["list", "--store", "aws", "--json"], None);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["secrets"].as_array().unwrap().len(), 1, "{v}");
}

/// One store that does not answer is a warning, not the end of the command. A locked
/// keyring must not stop a service whose values are all in the other store.
#[test]
fn a_store_that_does_not_answer_is_a_warning() {
    let env = Env::new();
    env.set("app/prod/TOKEN", SECRET);
    let fake = fake_vendors(&env);
    let mut c = env.cmd();
    fake.apply(&mut c);
    c.args(["store", "add-bitwarden", "bw"]).assert().success();

    // `list` prints the names of the stores that answered, with one warning line.
    let mut c = env.cmd();
    fake.apply(&mut c);
    c.env_remove("BW_SESSION")
        .args(["list"])
        .assert()
        .success()
        .stderr(predicates::str::contains("sealkeep: warning: store bw:"))
        .stdout(predicates::str::contains("app/prod/TOKEN"));

    // A folder run starts with the values of the store that answered.
    let mut c = env.cmd();
    fake.apply(&mut c);
    c.env_remove("BW_SESSION")
        .args([
            "run",
            "--all",
            "app/prod",
            "--",
            "sh",
            "-c",
            "echo ${#TOKEN}",
        ])
        .assert()
        .success()
        .stderr(predicates::str::contains("warning: bw:"))
        .stdout(predicates::str::contains("24"));

    // A name that only the store that does not answer has fails on its own name.
    let mut c = env.cmd();
    fake.apply(&mut c);
    c.env_remove("BW_SESSION")
        .args(["run", "bw:app/prod/OTHER", "--", "true"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("bw is locked"));

    // A store that a call names must answer.
    let mut c = env.cmd();
    fake.apply(&mut c);
    c.env_remove("BW_SESSION")
        .args(["run", "--all", "app/prod", "--store", "bw", "--", "true"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("bw unlock --raw"));
}
