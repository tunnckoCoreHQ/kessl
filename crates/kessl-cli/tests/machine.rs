//! The commands of `kessl server`, the server on this machine, in the real binary.

use std::ffi::OsStr;
use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{LazyLock, mpsc};
use std::thread::{self, sleep};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{env, iter};

use kessl_core::api::ClientAccess;
use kessl_core::client::Address;
use kessl_core::settings::{Program, Setting};
use kessl_core::vault::KeyPair;
use serde_json::{Value, json};
use tempfile::TempDir;
use ureq::RequestBuilder;
use ureq::typestate::{WithBody, WithoutBody};

const KESSL: &str = env!("CARGO_BIN_EXE_kessl");

/// The PIN of every vault of these tests.
const PIN: &str = "1234";

/// The command `kessl server`, with no command of its own yet.
fn kessl_server() -> Command {
    let mut command = Command::new(KESSL);
    command.arg("server");

    command
}

/// A running server that stops when the test ends, and the socket of its vault.
struct Running {
    process: Child,
    socket: PathBuf,
    address: Address,
    agent: ureq::Agent,
}

impl Running {
    fn get(&self, path: &str) -> RequestBuilder<WithoutBody> {
        self.agent.get(self.address.url(path))
    }

    fn post(&self, path: &str) -> RequestBuilder<WithBody> {
        self.agent.post(self.address.url(path))
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// An address of this machine with a free port.
fn free_address() -> String {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    format!("127.0.0.1:{port}")
}
/// Waits until a server listens, as `connects` sees it.
fn wait_for_the_server(connects: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !connects() {
        assert!(Instant::now() < deadline, "the server does not listen");
        sleep(Duration::from_millis(50));
    }
}

/// Starts the server of this command with this runtime folder, and waits until it listens on the
/// socket of the vault.
fn serve(mut command: Command, runtime: &Path, vault: &str) -> Running {
    let socket = runtime.join("kessl").join(format!("{vault}.sock"));
    let address = Address::Socket(socket.clone());
    let process = command.env("XDG_RUNTIME_DIR", runtime).spawn().unwrap();
    let running = Running {
        process,
        agent: address.agent(ureq::Agent::config_builder().build()),
        address,
        socket,
    };
    wait_for_the_server(|| UnixStream::connect(&running.socket).is_ok());

    running
}

/// Pairs a new client with a running server over the socket of its vault, as a client on this
/// machine does on its first request, and gives its client token.
fn pair(server: &Running, access: ClientAccess) -> String {
    kessl_core::client::pair_here(&server.address, "test", access, Duration::from_secs(10))
        .unwrap()
        .token
}

fn run(folder: &Path, dir: &Path, store: &str) -> Running {
    let mut command = kessl_server();
    command
        .args(["run", "--dir"])
        .arg(dir)
        .args(["--store", store])
        .env("KESSL_PIN", PIN)
        .env("KESSL_LOCK_AFTER", "never");

    serve(command, &folder.join("runtime"), "default")
}

#[test]
#[ignore = "needs systemd-creds for the user, with a TPM"]
fn init_then_run_serve_a_vault_in_a_temp_folder() {
    let folder = tempfile::tempdir().unwrap();
    let dir = folder.path().join("config");
    let store = format!("file://{}", folder.path().join("data").display());

    let init = kessl_server()
        .args(["init", "--dir"])
        .arg(&dir)
        .args(["--store", &store])
        .env("KESSL_PIN", PIN)
        .output()
        .unwrap();
    let recovery_key = String::from_utf8(init.stdout).unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert!(
        recovery_key.starts_with("AGE-SECRET-KEY-"),
        "{recovery_key}"
    );
    assert!(folder.path().join("data/vault/meta.age").is_file());
    assert!(dir.join("server.key").is_file());

    let again = kessl_server()
        .args(["init", "--dir"])
        .arg(&dir)
        .args(["--store", &store])
        .env("KESSL_PIN", PIN)
        .output()
        .unwrap();
    assert!(
        !again.status.success(),
        "a second init keeps the first vault"
    );

    let server = run(folder.path(), &dir, &store);
    let authorization = format!("Bearer {}", pair(&server, ClientAccess::Full));
    let status = server
        .get("/v1/status")
        .header("Authorization", &authorization)
        .call()
        .unwrap()
        .body_mut()
        .read_to_string()
        .unwrap();
    assert_eq!(status, r#"{"locked":false}"#);
    let refused = server.get("/v1/status").call();
    assert!(matches!(refused, Err(ureq::Error::StatusCode(401))));

    let entry = r#"{"site":"example.com","name":"alice","secret":{"kind":"note","text":"a note"}}"#;
    let created = server
        .post("/v1/entries")
        .header("Authorization", &authorization)
        .header("Content-Type", "application/json")
        .send(entry)
        .unwrap();
    assert_eq!(created.status(), 201);
    drop(server);

    let restarted = run(folder.path(), &dir, &store);
    let entries = restarted
        .get("/v1/entries?site=example.com")
        .header("Authorization", &authorization)
        .call()
        .unwrap()
        .body_mut()
        .read_to_string()
        .unwrap();
    assert!(entries.contains(r#""name":"alice""#), "{entries}");
}

/// A folder with a `systemd-creds` that seals nothing, so a test needs no TPM, and with a
/// `pinentry` that shows no prompt, so a test shows none on the screen of this machine.
static NO_KEY_PROTECTION: LazyLock<PathBuf> = LazyLock::new(|| {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join("no-key-protection");
    fs::create_dir_all(&folder).unwrap();

    let programs = [
        ("systemd-creds", "#!/bin/sh\nexec cat\n"),
        ("pinentry", "#!/bin/sh\nexit 1\n"),
    ];
    for (program, script) in programs {
        let file = folder.join(program);
        fs::write(&file, script).unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o755)).unwrap();
    }

    folder
});

/// The XDG folders of one test.
struct Home {
    folder: TempDir,
}

impl Home {
    fn new() -> Self {
        Self {
            folder: tempfile::tempdir().unwrap(),
        }
    }

    fn config(&self) -> PathBuf {
        self.folder.path().join("config")
    }

    fn data(&self) -> PathBuf {
        self.folder.path().join("data")
    }

    fn runtime(&self) -> PathBuf {
        self.folder.path().join("runtime")
    }

    /// One command of `kessl server`, with the XDG folders and the runtime folder of this home,
    /// no key protection, the PIN in the variable, no idle lock, and no other variable of a
    /// setting from the test run.
    fn command(&self, name: &str) -> Command {
        let path = env::var_os("PATH").unwrap();
        let folders = iter::once(NO_KEY_PROTECTION.clone()).chain(env::split_paths(&path));

        let mut command = kessl_server();
        command
            .arg(name)
            .env("XDG_CONFIG_HOME", self.config())
            .env("XDG_DATA_HOME", self.data())
            .env("XDG_RUNTIME_DIR", self.runtime())
            .env("PATH", env::join_paths(folders).unwrap());
        for setting in Setting::ALL {
            command.env_remove(setting.variable());
        }
        command
            .env("KESSL_PIN", PIN)
            .env("KESSL_LOCK_AFTER", "never")
            .env_remove("KESSL_NEW_PIN");

        command
    }

    /// Makes a vault, and gives its recovery key as `init` prints it.
    fn init(&self, flags: &[&str]) -> String {
        let init = self.command("init").args(flags).output().unwrap();

        assert!(
            init.status.success(),
            "{}",
            String::from_utf8_lossy(&init.stderr)
        );

        String::from_utf8(init.stdout).unwrap()
    }

    /// Runs the server of a vault, and waits until it listens on the socket of the vault.
    fn run(&self, vault: &str, flags: &[&str]) -> Running {
        let mut command = self.command("run");
        command.args(["--vault", vault]).args(flags);

        serve(command, &self.runtime(), vault)
    }
}

fn entries_of_example_com(server: &Running, client_token: &str) -> String {
    server
        .get("/v1/entries?site=example.com")
        .header("Authorization", format!("Bearer {client_token}"))
        .call()
        .unwrap()
        .body_mut()
        .read_to_string()
        .unwrap()
}

#[test]
fn two_vault_names_get_separate_folders_keys_tokens_and_entries() {
    let home = Home::new();
    home.init(&[]);
    home.init(&["--vault", "work"]);

    for name in ["default", "work"] {
        let data = home.data().join("kessl").join(name);
        assert!(data.join("vault/meta.age").is_file(), "{name}");
    }
    let default_dir = home.config().join("kessl/default");
    let work_dir = home.config().join("kessl/work");
    assert_ne!(
        fs::read(default_dir.join("server.key")).unwrap(),
        fs::read(work_dir.join("server.key")).unwrap()
    );

    let default = home.run("default", &[]);
    let work = home.run("work", &[]);
    let default_token = pair(&default, ClientAccess::Full);
    let work_token = pair(&work, ClientAccess::Full);
    let entry = r#"{"site":"example.com","name":"alice","secret":{"kind":"note","text":"a note"}}"#;
    let created = work
        .post("/v1/entries")
        .header("Authorization", format!("Bearer {work_token}"))
        .header("Content-Type", "application/json")
        .send(entry)
        .unwrap();
    assert_eq!(created.status(), 201);

    let of_work = entries_of_example_com(&work, &work_token);
    assert!(of_work.contains(r#""name":"alice""#), "{of_work}");
    let of_default = entries_of_example_com(&default, &default_token);
    assert!(!of_default.contains("alice"), "{of_default}");
    let refused = default
        .get("/v1/status")
        .header("Authorization", format!("Bearer {work_token}"))
        .call();
    assert!(matches!(refused, Err(ureq::Error::StatusCode(401))));
}

/// The lines that the command `clients` prints for the vault of this home, each one split at the
/// tabs.
fn listed_clients(home: &Home) -> Vec<Vec<String>> {
    let listed = home.command("clients").output().unwrap();
    assert!(listed.status.success(), "{}", error_of(&listed));

    String::from_utf8(listed.stdout)
        .unwrap()
        .lines()
        .map(|line| line.split('\t').map(str::to_owned).collect())
        .collect()
}

#[test]
fn the_user_at_the_server_adds_lists_and_removes_a_client_of_a_running_server() {
    let home = Home::new();
    home.init(&[]);
    let files: Vec<_> = fs::read_dir(home.config().join("kessl/default"))
        .unwrap()
        .map(|file| file.unwrap().file_name())
        .collect();
    assert_eq!(files, ["server.key"], "init writes no token file");

    let tcp_address = free_address();
    let server = home.run("default", &["--listen", &tcp_address]);
    let added = home
        .command("clients")
        .args(["add", "phone", "--access", "sign", "--listen", &tcp_address])
        .output()
        .unwrap();
    assert!(added.status.success(), "{}", error_of(&added));
    let url = String::from_utf8(added.stdout).unwrap();
    assert!(url.starts_with(&format!("http://{tcp_address}/#")), "{url}");
    let sign_token = kessl_core::client::pair(&url, Duration::from_secs(10))
        .unwrap()
        .token;
    let full_token = pair(&server, ClientAccess::Full);

    assert_eq!(status_of(&server, &sign_token), r#"{"locked":false}"#);
    let refused = server
        .get("/v1/entries")
        .header("Authorization", format!("Bearer {sign_token}"))
        .call();
    assert!(matches!(refused, Err(ureq::Error::StatusCode(401))));
    assert_eq!(entries_of_example_com(&server, &full_token), "[]");
    let rows: Vec<Vec<String>> = listed_clients(&home)
        .into_iter()
        .map(|client| client[1..].to_vec())
        .collect();
    assert_eq!(
        rows,
        [["phone", "sign", "paired"], ["test", "full", "paired"]]
    );

    let removed = home
        .command("clients")
        .args(["rm", "phone"])
        .output()
        .unwrap();
    assert!(removed.status.success(), "{}", error_of(&removed));
    let refused = server
        .get("/v1/status")
        .header("Authorization", format!("Bearer {sign_token}"))
        .call();
    assert!(
        matches!(refused, Err(ureq::Error::StatusCode(401))),
        "a removed client stops working at once"
    );
    assert_eq!(status_of(&server, &full_token), r#"{"locked":false}"#);
    let gone = home
        .command("clients")
        .args(["rm", "phone"])
        .output()
        .unwrap();
    assert!(!gone.status.success());
    assert_eq!(listed_clients(&home).len(), 1);
}

#[test]
fn clients_add_needs_an_address_that_a_client_of_another_machine_reaches() {
    let home = Home::new();
    home.init(&[]);

    let no_address = home
        .command("clients")
        .args(["add", "phone", "--access", "full"])
        .output()
        .unwrap();
    let reason = error_of(&no_address);
    assert!(!no_address.status.success());
    assert!(reason.contains("`--address`"), "{reason}");

    let added = home
        .command("clients")
        .args([
            "add",
            "phone",
            "--access",
            "full",
            "--address",
            "https://vault.example.com/kessl/",
        ])
        .output()
        .unwrap();
    let url = String::from_utf8(added.stdout).unwrap();
    let code = url
        .trim()
        .strip_prefix("https://vault.example.com/kessl/#")
        .unwrap();
    assert_eq!(code.len(), 48, "{url}");
    let rows: Vec<Vec<String>> = listed_clients(&home)
        .into_iter()
        .map(|client| client[1..].to_vec())
        .collect();
    assert_eq!(rows, [["phone", "full", "waiting"]]);

    for access in [&["--access", "admin"][..], &[]] {
        let refused = home
            .command("clients")
            .args(["add", "watch", "--address", "http://127.0.0.1:9"])
            .args(access)
            .output()
            .unwrap();
        assert!(!refused.status.success(), "{access:?}");
    }
    assert_eq!(listed_clients(&home).len(), 1);
}

#[test]
fn clients_of_a_folder_with_no_vault_stops_and_makes_no_file() {
    let home = Home::new();

    for command in [
        &["clients"][..],
        &["clients", "add", "phone", "--access", "full"],
    ] {
        let stopped = home
            .command(command[0])
            .args(&command[1..])
            .output()
            .unwrap();

        let reason = error_of(&stopped);
        assert!(!stopped.status.success(), "{command:?}");
        assert!(reason.contains("holds no vault"), "{command:?}: {reason}");
        assert_eq!(stopped.stdout, b"", "{command:?}");
    }
    assert!(!home.config().exists());
    assert!(!home.data().exists());
}

#[test]
fn a_bad_vault_name_is_refused_and_makes_no_folder() {
    let home = Home::new();
    let too_long = "a".repeat(65);

    for name in ["", "Work", "a b", "a/b", "..", "ä", &too_long] {
        let init = home
            .command("init")
            .arg(format!("--vault={name}"))
            .output()
            .unwrap();

        let reason = String::from_utf8_lossy(&init.stderr);
        assert!(!init.status.success(), "{name:?}");
        assert!(reason.contains("--vault"), "{name:?}: {reason}");
    }
    assert!(!home.config().exists());
    assert!(!home.data().exists());

    let longest = format!("{}-_09", "a".repeat(60));
    home.init(&["--vault", &longest]);
    assert!(home.config().join("kessl").join(longest).is_dir());
}

#[test]
fn the_dir_and_store_flags_win_over_the_vault_name() {
    let home = Home::new();
    let dir = home.folder.path().join("own");
    let stored = home.folder.path().join("stored");
    let store = format!("file://{}", stored.display());

    home.init(&["--vault", "work", "--dir", dir.to_str().unwrap()]);
    assert!(dir.join("server.key").is_file());
    assert!(!home.config().exists());
    assert!(home.data().join("kessl/work/vault/meta.age").is_file());

    home.init(&["--vault", "play", "--store", &store]);
    assert!(stored.join("vault/meta.age").is_file());
    assert!(home.config().join("kessl/play/server.key").is_file());
    assert!(!home.data().join("kessl/play").exists());
}

fn status_of(server: &Running, token: &str) -> String {
    server
        .get("/v1/status")
        .header("Authorization", format!("Bearer {token}"))
        .call()
        .unwrap()
        .body_mut()
        .read_to_string()
        .unwrap()
}

#[test]
fn run_listens_on_the_socket_of_its_vault_in_a_folder_that_only_its_user_can_open() {
    let home = Home::new();
    let dir = home.folder.path().join("own");
    home.init(&[]);
    home.init(&["--vault", "work", "--dir", dir.to_str().unwrap()]);
    // The folder of the sockets was open to other users before a server took it.
    let folder = home.runtime().join("kessl");
    fs::create_dir_all(&folder).unwrap();
    fs::set_permissions(&folder, Permissions::from_mode(0o777)).unwrap();

    let default = home.run("default", &[]);
    let work = home.run("work", &["--dir", dir.to_str().unwrap()]);

    assert_eq!(default.socket, folder.join("default.sock"));
    assert_eq!(work.socket, folder.join("work.sock"));
    for socket in [&default.socket, &work.socket] {
        let file_type = fs::metadata(socket).unwrap().file_type();
        assert!(file_type.is_socket(), "{}", socket.display());
    }
    let mode = fs::metadata(&folder).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700, "{mode:o}");

    let default_token = pair(&default, ClientAccess::Full);
    let work_token = pair(&work, ClientAccess::Full);
    assert_eq!(status_of(&work, &work_token), r#"{"locked":false}"#);
    assert_eq!(status_of(&default, &default_token), r#"{"locked":false}"#);
    let refused = default
        .get("/v1/status")
        .header("Authorization", format!("Bearer {work_token}"))
        .call();
    assert!(matches!(refused, Err(ureq::Error::StatusCode(401))));
}

/// The TCP sockets on which a process listens, as the kernel lists them in `/proc`.
fn tcp_listeners_of(process: &Child) -> usize {
    let sockets_of_the_process: Vec<String> = fs::read_dir(format!("/proc/{}/fd", process.id()))
        .unwrap()
        .filter_map(|descriptor| fs::read_link(descriptor.unwrap().path()).ok())
        .filter_map(|target| {
            let inode = target.to_str()?.strip_prefix("socket:[")?;

            Some(inode.strip_suffix(']')?.to_owned())
        })
        .collect();

    // One line for each TCP socket of the machine: field 3 is its state, and `0A` is `LISTEN`.
    // Field 9 is its inode. A machine with no IPv6 has no table `tcp6`.
    ["/proc/net/tcp", "/proc/net/tcp6"]
        .map(|table| fs::read_to_string(table).unwrap_or_default())
        .iter()
        .flat_map(|table| table.lines().skip(1))
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .filter(|fields| fields[3] == "0A")
        .filter(|fields| {
            sockets_of_the_process
                .iter()
                .any(|inode| inode == fields[9])
        })
        .count()
}

#[test]
fn run_listens_on_a_tcp_address_only_with_the_flag_listen() {
    let home = Home::new();
    home.init(&[]);

    let on_the_socket = home.run("default", &[]);
    let token = pair(&on_the_socket, ClientAccess::Full);
    assert_eq!(status_of(&on_the_socket, &token), r#"{"locked":false}"#);
    assert_eq!(tcp_listeners_of(&on_the_socket.process), 0);
    drop(on_the_socket);

    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let tcp_address = format!("127.0.0.1:{port}");
    let on_both = home.run("default", &["--listen", &tcp_address]);
    wait_for_the_server(|| TcpStream::connect(&tcp_address).is_ok());
    assert_eq!(tcp_listeners_of(&on_both.process), 1);

    let over_tcp = ureq::get(format!("http://{tcp_address}/v1/status"))
        .header("Authorization", format!("Bearer {token}"))
        .call()
        .unwrap()
        .body_mut()
        .read_to_string()
        .unwrap();
    assert_eq!(over_tcp, r#"{"locked":false}"#);
    let no_token = ureq::get(format!("http://{tcp_address}/v1/status")).call();
    assert!(matches!(no_token, Err(ureq::Error::StatusCode(401))));
    assert_eq!(status_of(&on_both, &token), r#"{"locked":false}"#);
}

#[test]
fn a_second_server_of_a_vault_stops_and_a_server_after_a_kill_takes_the_socket() {
    let home = Home::new();
    home.init(&[]);
    let first = home.run("default", &[]);
    let token = pair(&first, ClientAccess::Full);

    let second = home.command("run").output().unwrap();
    let reason = String::from_utf8_lossy(&second.stderr);
    assert!(!second.status.success(), "a second server runs");
    assert!(reason.contains("another server listens on"), "{reason}");
    assert_eq!(status_of(&first, &token), r#"{"locked":false}"#);

    let socket = first.socket.clone();
    drop(first);
    assert!(socket.exists(), "a killed server leaves its socket");
    let next = home.run("default", &[]);
    assert_eq!(status_of(&next, &token), r#"{"locked":false}"#);
}

#[test]
fn run_stops_when_its_user_has_no_runtime_folder_and_makes_no_vault() {
    let home = Home::new();

    for runtime in [None, Some("")] {
        let mut run = home.command("run");
        match runtime {
            Some(folder) => run.env("XDG_RUNTIME_DIR", folder),
            None => run.env_remove("XDG_RUNTIME_DIR"),
        };
        let stopped = run.output().unwrap();

        let reason = String::from_utf8_lossy(&stopped.stderr);
        assert!(!stopped.status.success(), "{runtime:?}");
        assert!(reason.contains("XDG_RUNTIME_DIR is not set"), "{reason}");
    }
    assert!(!home.config().exists());
    assert!(!home.data().exists());
}

#[test]
fn a_data_home_with_the_marks_of_a_url_in_its_name_holds_each_vault_in_its_own_folder() {
    let outer = tempfile::tempdir().unwrap();
    let folder = tempfile::Builder::new()
        .prefix("da#ta 100%41?x")
        .tempdir_in(outer.path())
        .unwrap();
    let home = Home { folder };
    home.init(&[]);
    home.init(&["--vault", "work"]);

    for name in ["default", "work"] {
        let data = home.data().join("kessl").join(name);
        assert!(data.join("vault/meta.age").is_file(), "{name}");
    }

    let server = home.run("default", &[]);
    let token = pair(&server, ClientAccess::Full);
    let entry = r#"{"site":"example.com","name":"alice","secret":{"kind":"note","text":"a note"}}"#;
    let created = server
        .post("/v1/entries")
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .send(entry)
        .unwrap();
    assert_eq!(created.status(), 201);
    let entries = entries_of_example_com(&server, &token);
    assert!(entries.contains(r#""name":"alice""#), "{entries}");
}

#[test]
fn run_with_no_vault_makes_one_and_listens_unlocked_and_a_later_run_starts_locked() {
    let home = Home::new();
    let mut first = home.command("run");
    first.stdout(Stdio::piped());
    let mut later = home.command("run");
    later.env_remove("KESSL_PIN").stdout(Stdio::piped());

    let mut first = serve(first, &home.runtime(), "default");
    let mut recovery_key = String::new();
    BufReader::new(first.process.stdout.take().unwrap())
        .read_line(&mut recovery_key)
        .unwrap();
    assert!(
        recovery_key.starts_with("AGE-SECRET-KEY-PQ-1"),
        "{recovery_key}"
    );
    assert!(home.data().join("kessl/default/vault/meta.age").is_file());
    let token = pair(&first, ClientAccess::Full);
    assert_eq!(status_of(&first, &token), r#"{"locked":false}"#);
    drop(first);

    let mut later = serve(later, &home.runtime(), "default");
    assert_eq!(status_of(&later, &token), r#"{"locked":true}"#);
    let unlocked = later
        .post("/v1/unlock")
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .send(format!(r#"{{"pin":"{PIN}"}}"#))
        .unwrap();
    assert_eq!(unlocked.status(), 204);
    assert_eq!(status_of(&later, &token), r#"{"locked":false}"#);

    let mut printed = later.process.stdout.take().unwrap();
    drop(later);
    let mut recovery_key_again = String::new();
    printed.read_to_string(&mut recovery_key_again).unwrap();
    assert_eq!(recovery_key_again, "", "the recovery key shows only once");
}

#[test]
fn with_no_vault_and_no_way_to_get_a_pin_run_and_init_stop_with_one_line_that_names_init() {
    let home = Home::new();

    for name in ["run", "init"] {
        let stopped = home.command(name).env_remove("KESSL_PIN").output().unwrap();

        let reason = String::from_utf8(stopped.stderr).unwrap();
        assert!(!stopped.status.success(), "{name}");
        assert_eq!(reason.lines().count(), 1, "{name}: {reason}");
        assert!(reason.contains("`kessl server init`"), "{name}: {reason}");
        assert_eq!(stopped.stdout, b"", "{name}");
    }
    assert!(!home.config().exists());
    assert!(!home.data().exists());
}

#[test]
fn a_pin_under_4_characters_makes_no_vault_and_no_folder() {
    let home = Home::new();

    for name in ["run", "init"] {
        let short = home.command(name).env("KESSL_PIN", "123").output().unwrap();

        let reason = String::from_utf8_lossy(&short.stderr);
        assert!(!short.status.success(), "{name}");
        assert!(reason.contains("4 characters"), "{name}: {reason}");
    }
    assert!(!home.config().exists());
    assert!(!home.data().exists());
}

#[test]
fn a_wrong_pin_in_the_variable_stops_run() {
    let home = Home::new();
    home.init(&[]);

    let wrong = home
        .command("run")
        .env("KESSL_PIN", "4321")
        .output()
        .unwrap();

    let reason = String::from_utf8_lossy(&wrong.stderr);
    assert!(!wrong.status.success());
    assert!(reason.contains("the PIN is wrong"), "{reason}");
}

#[test]
fn run_takes_the_idle_time_from_the_flag_then_the_variable_then_ten_minutes() {
    let home = Home::new();
    home.init(&[]);
    let mut token = None;
    let never: &[&str] = &["--lock-after", "never"];
    let half_an_hour: &[&str] = &["--lock-after", "30m"];

    for (flags, variable, idle_time) in [
        (&[][..], None, Some(10 * 60)),
        (&[], Some(""), Some(10 * 60)),
        (&[], Some("1h"), Some(60 * 60)),
        (&[], Some("never"), None),
        (half_an_hour, Some("1h"), Some(30 * 60)),
        (never, Some("1h"), None),
    ] {
        let mut command = home.command("run");
        command.args(flags).env_remove("KESSL_LOCK_AFTER");
        if let Some(variable) = variable {
            command.env("KESSL_LOCK_AFTER", variable);
        }
        let server = serve(command, &home.runtime(), "default");
        // The storage keeps the clients, so the client that paired with the first server is a
        // client of each later one.
        let token = token.get_or_insert_with(|| pair(&server, ClientAccess::Full));

        let status: Value = serde_json::from_str(&status_of(&server, token)).unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let time_left = status["locks_at"]
            .as_u64()
            .map(|locks_at| locks_at - now.as_secs());
        assert_eq!(status["locked"], false, "{flags:?} {variable:?}");
        match idle_time {
            Some(idle_time) => assert!(
                time_left.is_some_and(|left| (idle_time - 30..=idle_time).contains(&left)),
                "{flags:?} {variable:?}: {status}"
            ),
            None => assert_eq!(status, json!({"locked": false}), "{flags:?} {variable:?}"),
        }
    }
}

#[test]
fn run_refuses_an_idle_time_that_it_cannot_read_and_makes_no_vault() {
    let home = Home::new();

    for idle_time in ["soon", "30", "0s", "500ms", ""] {
        let by_flag = home
            .command("run")
            .arg(format!("--lock-after={idle_time}"))
            .output()
            .unwrap();
        let reason = String::from_utf8_lossy(&by_flag.stderr);
        assert_eq!(by_flag.status.code(), Some(1), "{idle_time:?}: {reason}");
        assert!(reason.contains("--lock-after"), "{idle_time:?}: {reason}");
    }

    for idle_time in ["soon", "0s"] {
        let by_variable = home
            .command("run")
            .env("KESSL_LOCK_AFTER", idle_time)
            .output()
            .unwrap();
        let reason = String::from_utf8_lossy(&by_variable.stderr);
        assert_eq!(
            by_variable.status.code(),
            Some(1),
            "{idle_time:?}: {reason}"
        );
        assert!(
            reason.contains("KESSL_LOCK_AFTER"),
            "{idle_time:?}: {reason}"
        );
    }
    assert!(!home.config().exists());
    assert!(!home.data().exists());
}

#[test]
fn run_locks_an_idle_server_with_its_timer_when_no_request_comes() {
    let home = Home::new();
    home.init(&[]);
    let mut command = home.command("run");
    command.args(["--lock-after", "1s"]).stderr(Stdio::piped());
    let mut server = serve(command, &home.runtime(), "default");
    let token = pair(&server, ClientAccess::Full);

    let notes = BufReader::new(server.process.stderr.take().unwrap());
    let (send, notes_of_server) = mpsc::channel();
    thread::spawn(move || {
        for note in notes.lines().map_while(Result::ok) {
            if send.send(note).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let time_left = deadline.saturating_duration_since(Instant::now());
        let note = notes_of_server
            .recv_timeout(time_left)
            .expect("the timer locks no server");
        if note.contains("the idle time is over") {
            break;
        }
    }

    assert_eq!(status_of(&server, &token), r#"{"locked":true}"#);
}

fn add_note(server: &Running, client_token: &str, name: &str) {
    let entry = format!(
        r#"{{"site":"example.com","name":"{name}","secret":{{"kind":"note","text":"a note"}}}}"#
    );
    let created = server
        .post("/v1/entries")
        .header("Authorization", format!("Bearer {client_token}"))
        .header("Content-Type", "application/json")
        .send(entry)
        .unwrap();

    assert_eq!(created.status(), 201);
}

#[test]
fn join_makes_the_files_of_a_second_server_and_no_vault() {
    let home = Home::new();

    let join = home
        .command("join")
        .args(["--vault", "second"])
        .output()
        .unwrap();

    let recipient = String::from_utf8(join.stdout).unwrap();
    let dir = home.config().join("kessl/second");
    assert!(
        join.status.success(),
        "{}",
        String::from_utf8_lossy(&join.stderr)
    );
    assert!(recipient.starts_with("age1pq1"), "{recipient}");
    assert!(recipient.ends_with('\n'), "{recipient}");
    let files: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|file| file.unwrap().file_name())
        .collect();
    assert_eq!(files, ["server.key"], "join writes no token file");
    let mode = fs::metadata(dir.join("server.key")).unwrap().permissions();
    assert_eq!(mode.mode() & 0o777, 0o600);
    assert!(!home.data().exists(), "join makes no vault");

    let again = home
        .command("join")
        .args(["--vault", "second"])
        .output()
        .unwrap();
    assert!(
        !again.status.success(),
        "a second join keeps the server key"
    );
}

#[test]
fn a_second_server_serves_the_vault_of_the_first_after_add_server() {
    let home = Home::new();
    home.init(&[]);
    let store = format!("file://{}", home.data().join("kessl/default").display());
    let first = home.run("default", &[]);
    let first_token = pair(&first, ClientAccess::Full);
    add_note(&first, &first_token, "before");

    let join = home
        .command("join")
        .args(["--vault", "second"])
        .output()
        .unwrap();
    let recipient = String::from_utf8(join.stdout).unwrap();
    let no_slot = home
        .command("run")
        .args(["--vault", "second", "--store", &store])
        .output()
        .unwrap();
    let reason = String::from_utf8_lossy(&no_slot.stderr);
    assert!(!no_slot.status.success());
    assert!(reason.contains("no slot"), "{reason}");

    let added = home.command("add-server").arg(&recipient).output().unwrap();
    assert!(
        added.status.success(),
        "{}",
        String::from_utf8_lossy(&added.stderr)
    );
    add_note(&first, &first_token, "after");

    let second = home.run("second", &["--store", &store]);
    // The two servers keep their clients in the storage that they share, so a client of one is
    // a client of the other.
    let entries = entries_of_example_com(&second, &first_token);
    assert!(entries.contains(r#""name":"before""#), "{entries}");
    assert!(entries.contains(r#""name":"after""#), "{entries}");
}

#[test]
fn add_server_needs_the_pin_of_its_server_and_a_text_that_is_a_recipient() {
    let home = Home::new();
    home.init(&[]);
    let join = home
        .command("join")
        .args(["--vault", "second"])
        .output()
        .unwrap();
    let recipient = String::from_utf8(join.stdout).unwrap();
    let stopped = |command: &mut Command| {
        let output = command.output().unwrap();
        assert!(!output.status.success());

        String::from_utf8(output.stderr).unwrap()
    };

    let wrong_pin = stopped(
        home.command("add-server")
            .arg(&recipient)
            .env("KESSL_PIN", "4321"),
    );
    assert!(wrong_pin.contains("the PIN is wrong"), "{wrong_pin}");
    let no_pin = stopped(
        home.command("add-server")
            .arg(&recipient)
            .env_remove("KESSL_PIN"),
    );
    assert!(no_pin.contains("$KESSL_PIN"), "{no_pin}");
    let no_recipient = stopped(home.command("add-server").arg("age1pq1notarecipient"));
    assert!(no_recipient.contains("not a recipient"), "{no_recipient}");
}

/// A pinentry program of a test, in a folder of its own. It writes its process id to the file
/// `runs` and each command that it gets to the file `commands`. It answers `GETPIN` with the
/// lines that the test gives for that run, and it waits for them.
struct FakePinentry {
    folder: TempDir,
}

const FAKE_PINENTRY: &str = r#"#!/bin/sh
here=$(dirname "$0")
echo "$$" >> "$here/runs"
run=$(($(wc -l < "$here/runs")))

echo "OK Pleased to meet you"
while read -r command; do
    printf '%s\n' "$command" >> "$here/commands"
    case "$command" in
        GETPIN)
            until [ -e "$here/answer-$run" ]; do sleep 0.05; done
            cat "$here/answer-$run"
            ;;
        BYE)
            echo "OK closing connection"
            exit 0
            ;;
        *)
            echo OK
            ;;
    esac
done
"#;

impl FakePinentry {
    fn new() -> Self {
        let folder = tempfile::tempdir().unwrap();
        let program = folder.path().join("pinentry");
        fs::write(&program, FAKE_PINENTRY).unwrap();
        fs::set_permissions(&program, Permissions::from_mode(0o755)).unwrap();

        Self { folder }
    }

    fn program(&self) -> PathBuf {
        self.folder.path().join("pinentry")
    }

    /// Gives the lines that one run of the program answers `GETPIN` with. The runs count from 1.
    fn answers(&self, run: usize, lines: &str) {
        let answer = self.folder.path().join(format!("answer-{run}"));
        let written = self.folder.path().join("written");

        // The program reads the file when it is there, so it must be complete then.
        fs::write(&written, lines).unwrap();
        fs::rename(&written, &answer).unwrap();
    }

    fn lines_of(&self, file: &str) -> Vec<String> {
        let text = fs::read_to_string(self.folder.path().join(file)).unwrap_or_default();

        text.lines().map(str::to_owned).collect()
    }

    fn commands(&self) -> Vec<String> {
        self.lines_of("commands")
    }

    /// The process id of each run of the program.
    fn runs(&self) -> Vec<String> {
        self.lines_of("runs")
    }

    /// Waits until the program has run this many times.
    fn has_run(&self, times: usize) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while self.runs().len() < times {
            assert!(
                Instant::now() < deadline,
                "the pinentry program does not run"
            );
            sleep(Duration::from_millis(20));
        }
    }
}

/// A locked server of the vault of this home, with a pinentry program. Its standard error goes
/// to the file `log` of the home.
fn run_locked(home: &Home, pinentry: &Path) -> Running {
    let log = fs::File::create(home.folder.path().join("log")).unwrap();
    let mut command = home.command("run");
    command
        .env_remove("KESSL_PIN")
        .arg("--pinentry")
        .arg(pinentry)
        .stderr(log);

    serve(command, &home.runtime(), "default")
}

fn log_of(home: &Home) -> String {
    fs::read_to_string(home.folder.path().join("log")).unwrap()
}

/// The status and the body of a request for every entry.
fn every_entry(server: &Running, client_token: &str) -> (u16, String) {
    let mut answer = server
        .get("/v1/entries")
        .header("Authorization", format!("Bearer {client_token}"))
        .config()
        .http_status_as_error(false)
        .build()
        .call()
        .unwrap();

    let status = answer.status().as_u16();

    (status, answer.body_mut().read_to_string().unwrap())
}

#[test]
fn a_locked_server_asks_for_the_pin_with_the_pinentry_program_and_answers_the_same_request() {
    let home = Home::new();
    home.init(&[]);
    let pinentry = FakePinentry::new();
    let server = run_locked(&home, &pinentry.program());
    let token = pair(&server, ClientAccess::Full);
    assert_eq!(status_of(&server, &token), r#"{"locked":true}"#);

    pinentry.answers(1, "D 4321\nOK\n");
    pinentry.answers(2, &format!("D {PIN}\nOK\n"));
    let entries = every_entry(&server, &token);

    assert_eq!(entries, (200, "[]".to_owned()));
    assert_eq!(status_of(&server, &token), r#"{"locked":false}"#);
    let asks = [
        "SETTITLE kessl",
        "SETDESC Type the PIN of the vault \"default\" to unlock the server of kessl.",
        "SETPROMPT PIN:",
    ];
    let wrong_pin = ["SETERROR The PIN is wrong. Try again."];
    let gets = ["GETPIN", "BYE"];
    assert_eq!(
        pinentry.commands(),
        [&asks[..], &gets, &asks, &wrong_pin, &gets].concat()
    );

    let log = log_of(&home);
    let starts_locked =
        "the server starts locked, and it asks for the PIN when a request needs an entry";
    assert!(log.contains(starts_locked), "{log}");
    assert!(!log.contains("no pinentry program"), "{log}");
}

#[test]
fn a_pin_with_a_percent_sign_comes_whole_from_the_pinentry_program() {
    let home = Home::new();
    let init = home
        .command("init")
        .env("KESSL_PIN", "50% of 4")
        .output()
        .unwrap();
    assert!(init.status.success());
    let pinentry = FakePinentry::new();
    let server = run_locked(&home, &pinentry.program());
    let token = pair(&server, ClientAccess::Full);

    // The data of a long answer comes in more than one line, and a `%` comes as `%25`.
    pinentry.answers(1, "# a comment\nD 50%25\nD  of 4\nOK\n");
    let entries = every_entry(&server, &token);

    assert_eq!(entries, (200, "[]".to_owned()));
}

#[test]
fn a_prompt_that_the_user_cancels_gives_423_and_no_second_prompt_at_once() {
    let home = Home::new();
    home.init(&[]);
    let pinentry = FakePinentry::new();
    let server = run_locked(&home, &pinentry.program());
    let token = pair(&server, ClientAccess::Full);

    pinentry.answers(1, "ERR 83886179 Operation cancelled <Pinentry>\n");
    let canceled = every_entry(&server, &token);
    let at_once = every_entry(&server, &token);

    assert_eq!(canceled.0, 423);
    assert!(canceled.1.contains(r#""error":"locked""#), "{}", canceled.1);
    assert_eq!(at_once.0, 423);
    assert_eq!(pinentry.runs().len(), 1, "the program ran again at once");
    assert_eq!(status_of(&server, &token), r#"{"locked":true}"#);

    let log = log_of(&home);
    let gave_no_pin = "the prompt gave no PIN: 83886179 Operation cancelled <Pinentry>";
    assert_eq!(log.matches(gave_no_pin).count(), 1, "{log}");
}

#[test]
fn with_no_pinentry_program_run_says_so_once_and_a_locked_server_answers_423() {
    let home = Home::new();
    home.init(&[]);
    let server = run_locked(&home, Path::new("no-such-pinentry"));
    let token = pair(&server, ClientAccess::Full);

    for _ in 0..2 {
        let (status, body) = every_entry(&server, &token);
        assert_eq!(status, 423);
        assert!(body.contains(r#""error":"locked""#), "{body}");
    }

    let log = log_of(&home);
    let no_program = "no pinentry program no-such-pinentry, so a locked server asks for no PIN";
    assert_eq!(log.matches(no_program).count(), 1, "{log}");
    assert!(
        log.contains("the server starts locked, and `kessl unlock` unlocks it"),
        "{log}"
    );
}

#[test]
fn a_client_that_gives_up_takes_the_pinentry_program_away() {
    let home = Home::new();
    home.init(&[]);
    let pinentry = FakePinentry::new();
    let server = run_locked(&home, &pinentry.program());
    let token = pair(&server, ClientAccess::Full);

    let gave_up = server
        .get("/v1/entries")
        .header("Authorization", format!("Bearer {token}"))
        .config()
        .timeout_global(Some(Duration::from_millis(500)))
        .build()
        .call();
    assert!(
        matches!(gave_up, Err(ureq::Error::Timeout(_))),
        "{gave_up:?}"
    );

    pinentry.has_run(1);
    let program = Path::new("/proc").join(&pinentry.runs()[0]);
    let deadline = Instant::now() + Duration::from_secs(20);
    while program.exists() {
        assert!(Instant::now() < deadline, "the pinentry program still runs");
        sleep(Duration::from_millis(20));
    }

    pinentry.answers(2, &format!("D {PIN}\nOK\n"));
    let entries = every_entry(&server, &token);

    assert_eq!(entries, (200, "[]".to_owned()));
    assert_eq!(pinentry.runs().len(), 2, "the next request asks at once");
}

/// The status and the body of a request for a new service key.
fn new_service_key(server: &Running, client_token: &str, new: &Value) -> (u16, Value) {
    let mut answer = server
        .post("/v1/service-keys")
        .header("Authorization", format!("Bearer {client_token}"))
        .header("Content-Type", "application/json")
        .config()
        .http_status_as_error(false)
        .build()
        .send(new.to_string())
        .unwrap();

    let status = answer.status().as_u16();
    let body = answer.body_mut().read_to_string().unwrap();

    (status, serde_json::from_str(&body).unwrap())
}

#[test]
fn the_pinentry_program_names_each_new_service_key_also_on_an_unlocked_server() {
    let home = Home::new();
    home.init(&[]);
    let pinentry = FakePinentry::new();
    let server = run_locked(&home, &pinentry.program());
    let token = pair(&server, ClientAccess::Full);
    let unlocked = server
        .post("/v1/unlock")
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .send(format!(r#"{{"pin":"{PIN}"}}"#))
        .unwrap();
    assert_eq!(unlocked.status(), 204);

    pinentry.answers(1, &format!("D {PIN}\nOK\n"));
    let new = json!({"name": "claude-code@laptop", "access": "write"});
    let (status, made) = new_service_key(&server, &token, &new);
    assert_eq!(status, 201, "{made}");
    assert_eq!(status_of(&server, &token), r#"{"locked":false}"#);

    // A name cannot add a line to the prompt, and its `%` comes as `%25`.
    pinentry.answers(2, "ERR 83886179 Operation cancelled <Pinentry>\n");
    let new = json!({"name": "50%\nread", "access": "read"});
    let (status, refused) = new_service_key(&server, &token, &new);
    assert_eq!((status, &refused["error"]), (403, &json!("not_confirmed")));

    let descriptions: Vec<String> = pinentry
        .commands()
        .into_iter()
        .filter(|command| command.starts_with("SETDESC "))
        .collect();
    let of_vault =
        "SETDESC Type the PIN of the vault \"default\" to give an agent a new service key";
    assert_eq!(
        descriptions,
        [
            format!("{of_vault} with the access write, named \"claude-code@laptop\"."),
            format!("{of_vault} with the access read, named \"50%25\u{FFFD}read\"."),
        ]
    );
}

#[test]
fn the_address_to_listen_on_comes_from_the_flag_then_the_variable_then_the_config_file() {
    let home = Home::new();
    home.init(&[]);
    let dir = home.config().join("kessl/default");
    let (of_file, of_variable, of_flag) = (free_address(), free_address(), free_address());
    fs::write(dir.join("config.toml"), format!("listen = \"{of_file}\"\n")).unwrap();
    let serve_on = |command: Command, address: &str| {
        let running = serve(command, &home.runtime(), "default");
        wait_for_the_server(|| TcpStream::connect(address).is_ok());

        running
    };

    let by_file = serve_on(home.command("run"), &of_file);
    drop(by_file);

    let mut command = home.command("run");
    command.env("KESSL_LISTEN", &of_variable);
    let by_variable = serve_on(command, &of_variable);
    assert!(TcpStream::connect(&of_file).is_err());
    drop(by_variable);

    let mut command = home.command("run");
    command
        .env("KESSL_LISTEN", &of_variable)
        .args(["--listen", &of_flag]);
    let _by_flag = serve_on(command, &of_flag);
    assert!(TcpStream::connect(&of_variable).is_err());
    assert!(TcpStream::connect(&of_file).is_err());
}

#[test]
fn init_and_run_take_the_folder_from_the_variable_and_the_storage_from_its_config_file() {
    let home = Home::new();
    let own = home.folder.path().join("own");
    let stored = home.folder.path().join("stored");
    fs::create_dir(&own).unwrap();
    let config = format!("store = \"file://{}\"\n", stored.display());
    fs::write(own.join("config.toml"), config).unwrap();

    let init = home
        .command("init")
        .env("KESSL_DIR", &own)
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert!(own.join("server.key").is_file());
    assert!(stored.join("vault/meta.age").is_file());
    assert!(!home.config().exists());
    assert!(!home.data().exists());

    let mut command = home.command("run");
    command.env("KESSL_DIR", &own);
    let server = serve(command, &home.runtime(), "default");
    let client_token = pair(&server, ClientAccess::Full);
    assert_eq!(status_of(&server, &client_token), r#"{"locked":false}"#);
}

#[test]
fn init_takes_the_vault_and_the_storage_from_their_variables_before_the_config_file() {
    let home = Home::new();
    let work = home.config().join("kessl/work");
    let of_file = home.folder.path().join("of-the-file");
    let of_variable = home.folder.path().join("of-the-variable");
    fs::create_dir_all(&work).unwrap();
    let config = format!("store = \"file://{}\"\n", of_file.display());
    fs::write(work.join("config.toml"), config).unwrap();

    let init = home
        .command("init")
        .env("KESSL_VAULT", "work")
        .env("KESSL_STORE", format!("file://{}", of_variable.display()))
        .output()
        .unwrap();

    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert!(work.join("server.key").is_file());
    assert!(of_variable.join("vault/meta.age").is_file());
    assert!(!of_file.exists());
    assert!(!home.config().join("kessl/default").exists());
}

#[test]
fn a_config_file_with_a_mistake_stops_the_server_and_the_error_names_the_file() {
    let home = Home::new();
    home.init(&[]);
    let config_file = home.config().join("kessl/default/config.toml");

    for (text, mistake) in [
        ("lsiten = \"127.0.0.1:1\"\n", "`lsiten` is no setting"),
        ("pin = \"1234\"\n", "`pin` is no setting"),
        ("vault = \"work\"\n", "`vault` finds this file"),
        ("listen = [\"127.0.0.1:1\"]\n", "`listen` is a list"),
        ("listen = \"nowhere\"\n", "gives \"nowhere\" for `listen`"),
        ("store = \"no-scheme\"\n", "gives \"no-scheme\" for `store`"),
    ] {
        fs::write(&config_file, text).unwrap();

        let run = home.command("run").output().unwrap();

        let reason = String::from_utf8_lossy(&run.stderr);
        assert!(!run.status.success(), "{text}");
        assert!(reason.contains(mistake), "{text}: {reason}");
        assert!(
            reason.contains(config_file.to_str().unwrap()),
            "{text}: {reason}"
        );
    }
}

#[test]
fn the_flags_of_run_are_the_settings_of_the_server() {
    let help = kessl_server().args(["run", "--help"]).output().unwrap();
    let help = String::from_utf8(help.stdout).unwrap();

    for setting in Setting::ALL {
        let of_the_server = setting.programs().contains(&Program::Server);
        let flag = format!("{} <", setting.flag());
        assert_eq!(help.contains(&flag), of_the_server, "{flag}: {help}");
    }
    assert!(help.contains("KESSL_<NAME>"), "{help}");
}

#[test]
fn the_server_refuses_the_flags_of_the_cli() {
    let home = Home::new();

    for (flag, given) in [
        ("--json", "--json"),
        ("--server", "--server=http://127.0.0.1:9"),
        ("--client-token-file", "--client-token-file=/own.token"),
    ] {
        for arguments in [["server", "clients", given], [given, "server", "clients"]] {
            let refused = Command::new(KESSL)
                .args(arguments)
                .env("XDG_CONFIG_HOME", home.config())
                .env("XDG_DATA_HOME", home.data())
                .env("XDG_RUNTIME_DIR", home.runtime())
                .output()
                .unwrap();

            let reason = String::from_utf8(refused.stderr).unwrap();
            assert_eq!(refused.status.code(), Some(2), "{arguments:?}: {reason}");
            assert!(
                reason.contains(&format!("the server takes no {flag}")),
                "{arguments:?}: {reason}"
            );
        }
    }
    assert!(!home.config().exists());
}

#[test]
fn a_home_variable_that_is_no_text_stops_the_server_and_makes_no_folder() {
    let home = Home::new();
    let no_text = OsStr::from_bytes(b"/tmp/no-text-\xff");

    let init = home
        .command("init")
        .env("XDG_CONFIG_HOME", no_text)
        .output()
        .unwrap();

    let reason = String::from_utf8_lossy(&init.stderr);
    assert!(!init.status.success());
    assert!(
        reason.contains("the variable XDG_CONFIG_HOME is no UTF-8 text"),
        "{reason}"
    );
    assert!(!home.data().exists());
}

/// Runs a command that ends by itself, with a text on its standard input, which is no terminal.
fn run_with_input(command: &mut Command, input: &str) -> Output {
    let mut process = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = process.stdin.take().unwrap();
    stdin.write_all(input.as_bytes()).unwrap();
    drop(stdin);

    let deadline = Instant::now() + Duration::from_secs(20);
    while process.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            process.kill().unwrap();
            panic!("the command does not end");
        }
        sleep(Duration::from_millis(20));
    }

    process.wait_with_output().unwrap()
}

fn error_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// Runs the server of a folder until the end of the test, with this PIN.
fn run_with_pin(home: &Home, dir: &Path, pin: &str) -> Running {
    let mut run = home.command("run");
    run.arg("--dir").arg(dir).env("KESSL_PIN", pin);

    serve(run, &home.runtime(), "default")
}

#[test]
fn recover_makes_a_vault_usable_in_a_folder_with_no_server_key() {
    let home = Home::new();
    let recovery_key = home.init(&[]);
    let old_server = home.run("default", &[]);
    let token = pair(&old_server, ClientAccess::Full);
    add_note(&old_server, &token, "alice");
    drop(old_server);
    let new_dir = home.folder.path().join("new/machine");

    let recover = run_with_input(
        home.command("recover")
            .arg("--dir")
            .arg(&new_dir)
            .env("KESSL_NEW_PIN", "a new pin"),
        &recovery_key,
    );

    assert!(recover.status.success(), "{}", error_of(&recover));
    let recipient = String::from_utf8(recover.stdout).unwrap();
    assert!(recipient.starts_with("age1pq1"), "{recipient}");
    assert_eq!(mode_of(&new_dir), 0o700);
    assert_eq!(mode_of(&new_dir.join("server.key")), 0o600);
    assert!(!new_dir.join("client.token").exists());

    let with_the_old_pin = run_with_input(home.command("run").arg("--dir").arg(&new_dir), "");
    assert!(
        error_of(&with_the_old_pin).contains("the PIN is wrong"),
        "{}",
        error_of(&with_the_old_pin)
    );
    let with_the_old_key = run_with_input(&mut home.command("run"), "");
    assert!(
        error_of(&with_the_old_key).contains("no slot"),
        "{}",
        error_of(&with_the_old_key)
    );
    // The paired clients stay, because the storage keeps them.
    let entries = entries_of_example_com(&run_with_pin(&home, &new_dir, "a new pin"), &token);
    assert!(entries.contains(r#""name":"alice""#), "{entries}");
}

#[test]
fn rotate_replaces_the_server_key_and_the_old_one_opens_nothing_and_the_clients_stay() {
    let home = Home::new();
    home.init(&[]);
    let dir = home.config().join("kessl/default");
    let old_server_key = fs::read(dir.join("server.key")).unwrap();
    let old_server = home.run("default", &[]);
    let token = pair(&old_server, ClientAccess::Full);
    add_note(&old_server, &token, "alice");
    drop(old_server);

    let rotate = run_with_input(home.command("rotate").env("KESSL_NEW_PIN", "a new pin"), "");

    assert!(rotate.status.success(), "{}", error_of(&rotate));
    assert!(rotate.stdout.starts_with(b"age1pq1"));
    assert_ne!(fs::read(dir.join("server.key")).unwrap(), old_server_key);
    assert!(!dir.join("server.key.new").exists());

    let server = run_with_pin(&home, &dir, "a new pin");
    let entries = entries_of_example_com(&server, &token);
    assert!(entries.contains(r#""name":"alice""#), "{entries}");
    drop(server);

    fs::write(dir.join("server.key"), &old_server_key).unwrap();
    let with_the_old_key = run_with_input(&mut home.command("run"), "");
    assert!(
        error_of(&with_the_old_key).contains("no slot"),
        "{}",
        error_of(&with_the_old_key)
    );
}

#[test]
fn rotate_and_recover_keep_the_slot_of_a_second_server() {
    let home = Home::new();
    let recovery_key = home.init(&[]);
    let store = format!("file://{}", home.data().join("kessl/default").display());
    let join = home
        .command("join")
        .args(["--vault", "second"])
        .output()
        .unwrap();
    let second = String::from_utf8(join.stdout).unwrap();
    let added = home.command("add-server").arg(&second).output().unwrap();
    assert!(added.status.success(), "{}", error_of(&added));

    let rotate = run_with_input(home.command("rotate").env("KESSL_NEW_PIN", PIN), "");
    assert!(rotate.status.success(), "{}", error_of(&rotate));
    let which_one = run_with_input(
        home.command("recover")
            .args(["--vault", "second", "--store", &store])
            .env("KESSL_NEW_PIN", PIN),
        &recovery_key,
    );
    assert!(
        error_of(&which_one).contains("more than one server key"),
        "{}",
        error_of(&which_one)
    );
    let recover = run_with_input(
        home.command("recover")
            .args(["--vault", "second", "--store", &store])
            .args(["--replace", second.trim()])
            .env("KESSL_NEW_PIN", PIN),
        &recovery_key,
    );
    assert!(recover.status.success(), "{}", error_of(&recover));

    let first = home.run("default", &[]);
    let token = pair(&first, ClientAccess::Full);
    add_note(&first, &token, "alice");
    drop(first);
    let second = home.run("second", &["--store", &store]);
    let entries = entries_of_example_com(&second, &token);
    assert!(entries.contains(r#""name":"alice""#), "{entries}");
}

#[test]
fn recover_changes_nothing_without_the_recovery_key_and_a_new_pin() {
    let home = Home::new();
    let recovery_key = home.init(&[]);
    let other_key = home.init(&["--vault", "other"]);
    let files = [
        home.config().join("kessl/default/server.key"),
        home.data().join("kessl/default/vault/meta.age"),
    ];
    let before = files.clone().map(|file| fs::read(file).unwrap());

    for (new_pin, input, reason) in [
        (Some("5678"), "", "holds no recovery key"),
        (Some("5678"), "not a key\n", "not a key pair"),
        (Some("5678"), other_key.as_str(), "no slot"),
        (Some("123"), recovery_key.as_str(), "4 characters"),
        (
            None,
            recovery_key.as_str(),
            "no terminal to ask for a new PIN",
        ),
    ] {
        let mut command = home.command("recover");
        if let Some(new_pin) = new_pin {
            command.env("KESSL_NEW_PIN", new_pin);
        }
        let recover = run_with_input(&mut command, input);

        assert!(!recover.status.success(), "{reason}");
        assert!(
            error_of(&recover).contains(reason),
            "{}",
            error_of(&recover)
        );
    }
    assert_eq!(files.map(|file| fs::read(file).unwrap()), before);
}

#[test]
fn pin_changes_the_pin_of_the_vault_and_keeps_the_server_key() {
    let home = Home::new();
    home.init(&[]);
    let dir = home.config().join("kessl/default");
    let file = dir.join("server.key");
    let opened_with =
        |pin: &str| KeyPair::from_pin_file(&fs::read(&file).unwrap(), pin).map(|key| key.to_text());
    let server_key = opened_with(PIN).unwrap();

    let changed = run_with_input(home.command("pin").env("KESSL_NEW_PIN", "a second pin"), "");

    assert!(changed.status.success(), "{}", error_of(&changed));
    assert_eq!(opened_with("a second pin").unwrap(), server_key);
    assert!(opened_with(PIN).is_err());
    assert_eq!(mode_of(&file), 0o600);
    assert!(!dir.join("server.key.new").exists());
    let server = run_with_pin(&home, &dir, "a second pin");
    let token = pair(&server, ClientAccess::Full);
    assert_eq!(status_of(&server, &token), r#"{"locked":false}"#);
}

#[test]
fn pin_changes_nothing_without_the_pin_and_a_new_one() {
    let home = Home::new();
    home.init(&[]);
    let file = home.config().join("kessl/default/server.key");
    let before = fs::read(&file).unwrap();

    for (pin, new_pin, reason) in [
        (None, Some("5678"), "$KESSL_PIN"),
        (Some("4321"), Some("5678"), "the PIN is wrong"),
        (Some(PIN), Some("123"), "4 characters"),
        (Some(PIN), None, "no terminal to ask for a new PIN"),
    ] {
        let mut command = home.command("pin");
        match pin {
            Some(pin) => command.env("KESSL_PIN", pin),
            None => command.env_remove("KESSL_PIN"),
        };
        if let Some(new_pin) = new_pin {
            command.env("KESSL_NEW_PIN", new_pin);
        }
        let refused = run_with_input(&mut command, "");

        assert!(!refused.status.success(), "{reason}");
        assert!(
            error_of(&refused).contains(reason),
            "{}",
            error_of(&refused)
        );
    }
    assert_eq!(fs::read(&file).unwrap(), before);
    assert!(!file.with_file_name("server.key.new").exists());
}

/// The two servers of the user: one on the storage of this machine, and one on another storage.
/// The command `copy` makes the two storages hold the same files, both ways.
#[test]
fn two_servers_on_two_storages_see_the_entries_of_each_other_after_a_copy() {
    let home = Home::new();
    home.init(&[]);
    let other_store = format!("file://{}", home.folder.path().join("other").display());
    let join = home
        .command("join")
        .args(["--vault", "second"])
        .output()
        .unwrap();
    let recipient = String::from_utf8(join.stdout).unwrap();
    let added = home.command("add-server").arg(&recipient).output().unwrap();
    assert!(added.status.success());
    let first = home.run("default", &[]);
    let first_token = pair(&first, ClientAccess::Full);
    add_note(&first, &first_token, "of the first");

    let copy = || {
        let copied = home.command("copy").arg(&other_store).output().unwrap();
        let report = String::from_utf8(copied.stderr).unwrap();
        assert!(copied.status.success(), "{report}");

        report
    };
    let first_copy = copy();
    let second = home.run("second", &["--store", &other_store]);
    // A copy takes the files of the vault and no client, so each storage has its own clients.
    let second_token = pair(&second, ClientAccess::Full);
    let of_second = entries_of_example_com(&second, &second_token);
    add_note(&second, &second_token, "of the second");
    let second_copy = copy();

    let of_first = entries_of_example_com(&first, &first_token);
    assert!(
        first_copy.contains("went to the other storage: 1."),
        "{first_copy}"
    );
    assert!(
        of_second.contains(r#""name":"of the first""#),
        "{of_second}"
    );
    assert!(second_copy.contains("came from it: 1."), "{second_copy}");
    assert!(of_first.contains(r#""name":"of the second""#), "{of_first}");
}
