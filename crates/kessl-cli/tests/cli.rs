//! The real binary `kessl` against a real `kessl server` on a temp folder.

use std::fs::{self, Permissions};
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::LazyLock;
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{env, iter};

use kessl_core::settings::{Program, Setting};
use serde_json::{Value, json};
use tempfile::TempDir;

const KESSL: &str = env!("CARGO_BIN_EXE_kessl");

/// The PIN of every vault of these tests.
const PIN: &str = "1234";

/// The key of the test values of RFC 4226, in base32.
const RFC_4226_KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/// A pinentry program of a test that shows nothing on the screen of this machine. It types the PIN
/// to confirm a new service key, and it cancels every other prompt, such as for an unlock.
const PINENTRY_THAT_CONFIRMS: &str = r#"#!/bin/sh
echo "OK Pleased to meet you"
pin=""
while read -r command; do
    case "$command" in
        "SETDESC "*" new service key "*) pin="1234"; echo OK ;;
        GETPIN)
            if [ -n "$pin" ]; then echo "D $pin"; echo OK
            else echo "ERR 83886179 Operation cancelled <Pinentry>"; fi
            ;;
        BYE) echo OK; exit 0 ;;
        *) echo OK ;;
    esac
done
"#;

/// A folder with a `systemd-creds` that seals nothing, so a test needs no TPM, and with a
/// `pinentry` that confirms each new service key and cancels every other prompt, so a test shows
/// none on the screen of this machine. The program `pinentry-cancels` cancels every prompt. The
/// tests of `kessl server` have a folder of their own, because they write other programs.
static NO_KEY_PROTECTION: LazyLock<PathBuf> = LazyLock::new(|| {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-no-key-protection");
    fs::create_dir_all(&folder).unwrap();

    let programs = [
        ("systemd-creds", "#!/bin/sh\nexec cat\n"),
        ("pinentry", PINENTRY_THAT_CONFIRMS),
        ("pinentry-cancels", "#!/bin/sh\nexit 1\n"),
    ];
    for (program, script) in programs {
        let file = folder.join(program);
        fs::write(&file, script).unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o755)).unwrap();
    }

    folder
});

/// What one run of `kessl` gave.
#[derive(Debug)]
struct Ran {
    exit: i32,
    out: String,
    err: String,
}

impl Ran {
    fn json(&self) -> Value {
        serde_json::from_str(&self.out).unwrap_or_else(|_| panic!("{self:?}"))
    }

    fn error(&self) -> Value {
        serde_json::from_str(&self.err).unwrap_or_else(|_| panic!("{self:?}"))
    }
}

/// The XDG folders of one test, and the servers that run on them until the test ends.
struct Home {
    folder: TempDir,
    servers: Vec<Child>,
}

impl Drop for Home {
    fn drop(&mut self) {
        for server in &mut self.servers {
            let _ = server.kill();
            let _ = server.wait();
        }
    }
}

impl Home {
    fn new() -> Self {
        Self {
            folder: tempfile::tempdir().unwrap(),
            servers: Vec::new(),
        }
    }

    /// A home with a running server of each of these vaults.
    fn serving(vaults: &[&str]) -> Self {
        let mut home = Self::new();
        for vault in vaults {
            home.serve(vault);
        }

        home
    }

    fn config(&self) -> PathBuf {
        self.folder.path().join("config")
    }

    fn runtime(&self) -> PathBuf {
        self.folder.path().join("runtime")
    }

    fn socket(&self, vault: &str) -> PathBuf {
        self.runtime().join("kessl").join(format!("{vault}.sock"))
    }

    fn vault_file(&self, vault: &str, file: &str) -> PathBuf {
        self.config().join("kessl").join(vault).join(file)
    }

    /// One command of `kessl server` with the PIN in the variable, so `init` makes the vault and
    /// `run` starts unlocked. The server has no idle lock, so its status is `unlocked` alone.
    fn server_command(&self, name: &str, vault: &str) -> Command {
        let path = env::var_os("PATH").unwrap();
        let folders = iter::once(NO_KEY_PROTECTION.clone()).chain(env::split_paths(&path));

        let mut command = Command::new(KESSL);
        without_the_variables_of_the_settings(&mut command);
        command
            .args(["server", name, "--vault", vault])
            .env("XDG_CONFIG_HOME", self.config())
            .env("XDG_DATA_HOME", self.folder.path().join("data"))
            .env("XDG_RUNTIME_DIR", self.runtime())
            .env("PATH", env::join_paths(folders).unwrap())
            .env("KESSL_PIN", PIN)
            .env("KESSL_LOCK_AFTER", "never")
            .stderr(Stdio::null());

        command
    }

    /// Makes the vault, and runs its server unlocked.
    fn serve(&mut self, vault: &str) {
        self.init(vault);

        let server = self.server_command("run", vault);
        self.run_server(vault, server);
    }

    /// Makes the vault, and runs its server unlocked with this pinentry program: a name in the
    /// folder of the fake programs or of `PATH`, or a program that is not there.
    fn serve_with_pinentry(&mut self, vault: &str, pinentry: &str) {
        self.init(vault);

        let mut server = self.server_command("run", vault);
        server.env("KESSL_PINENTRY", pinentry);
        self.run_server(vault, server);
    }

    /// Makes the vault, and runs its server unlocked with a TCP address too. Returns
    /// that address as a URL.
    fn serve_with_a_tcp_address(&mut self, vault: &str) -> String {
        self.init(vault);
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let tcp_address = format!("127.0.0.1:{port}");

        let mut server = self.server_command("run", vault);
        server.args(["--listen", &tcp_address]);
        self.run_server(vault, server);
        wait_for_the_server(|| TcpStream::connect(&tcp_address).is_ok());

        format!("http://{tcp_address}")
    }

    fn init(&self, vault: &str) {
        let init = self.server_command("init", vault).output().unwrap();

        assert!(init.status.success(), "init of {vault}");
    }

    /// Runs the server of a vault, waits until it listens on the socket of the vault, and pairs
    /// `kessl` of this home with it over that socket, as the first command of `kessl` does.
    fn run_server(&mut self, vault: &str, mut server: Command) {
        self.servers.push(server.spawn().unwrap());

        let socket = self.socket(vault);
        wait_for_the_server(|| UnixStream::connect(&socket).is_ok());
        self.value(&["status", "--vault", vault]);
    }

    /// The pairing that `kessl` keeps for a vault in this home.
    fn pairing(&self, vault: &str) -> Value {
        let text = fs::read_to_string(self.pairing_file(vault)).unwrap();

        serde_json::from_str(&text).unwrap()
    }

    fn pairing_file(&self, vault: &str) -> PathBuf {
        self.config()
            .join("kessl-client")
            .join(vault)
            .join("kessl.json")
    }

    /// The client token of the pairing of a vault.
    fn token(&self, vault: &str) -> String {
        self.pairing(vault)["token"].as_str().unwrap().to_owned()
    }

    /// A file that holds the client token of the pairing of a vault, for `--client-token-file`.
    fn token_file(&self, vault: &str) -> PathBuf {
        let file = self.folder.path().join(format!("{vault}.token"));
        fs::write(&file, self.token(vault)).unwrap();

        file
    }

    /// `kessl` with only the XDG folders and the runtime folder of this home: no flag and no
    /// variable of kessl.
    fn kessl(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(KESSL);
        command
            .args(arguments)
            .current_dir(self.folder.path())
            .env("XDG_CONFIG_HOME", self.config())
            .env("XDG_DATA_HOME", self.folder.path().join("data"))
            .env("XDG_RUNTIME_DIR", self.runtime())
            .env_remove("KESSL_TOKEN")
            .env_remove("KESSL_SERVICE_KEY")
            .env_remove("KESSL_PIN");
        without_the_variables_of_the_settings(&mut command);

        command
    }

    fn run(&self, arguments: &[&str]) -> Ran {
        run(&mut self.kessl(arguments), "")
    }

    /// Runs `kessl` and gives its standard output, which must be the only output.
    fn value(&self, arguments: &[&str]) -> String {
        self.value_with(arguments, "")
    }

    fn value_with(&self, arguments: &[&str], stdin: &str) -> String {
        let ran = run(&mut self.kessl(arguments), stdin);
        assert_eq!(
            (ran.exit, ran.err.as_str()),
            (0, ""),
            "{arguments:?}: {ran:?}"
        );

        ran.out
    }
}

/// Takes the variable of each setting of the test run away from a command.
fn without_the_variables_of_the_settings(command: &mut Command) {
    for setting in Setting::ALL {
        command.env_remove(setting.variable());
    }
}

/// Waits until a server listens, as `connects` sees it.
fn wait_for_the_server(connects: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !connects() {
        assert!(Instant::now() < deadline, "the server does not listen");
        sleep(Duration::from_millis(20));
    }
}

fn run(command: &mut Command, stdin: &str) -> Ran {
    let mut process = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = process.stdin.take().unwrap();
    input.write_all(stdin.as_bytes()).unwrap();
    drop(input);
    let output = process.wait_with_output().unwrap();

    Ran {
        exit: output.status.code().unwrap(),
        out: String::from_utf8(output.stdout).unwrap(),
        err: String::from_utf8(output.stderr).unwrap(),
    }
}

#[test]
fn every_kind_goes_through_add_ls_show_set_and_rm() {
    let home = Home::serving(&["default"]);
    let zeros = format!("{}=", "A".repeat(43));
    let ones = format!("{}8=", "/".repeat(42));
    let cases: [(&str, &[&str], &str, &str); 6] = [
        ("note", &[], "a note\nof two lines", "another note"),
        ("api_key", &[], "sk-one", "sk-two"),
        ("password", &["--username", "alice"], "hunter2", "hunter3"),
        (
            "totp",
            &["--digits", "8", "--period", "60"],
            RFC_4226_KEY,
            "JBSWY3DPEHPK3PXP",
        ),
        (
            "hotp",
            &["--counter", "5", "--algorithm", "sha256"],
            RFC_4226_KEY,
            "JBSWY3DPEHPK3PXP",
        ),
        ("seed", &[], &zeros, &ones),
    ];

    for (kind, fields, first, second) in cases {
        let entry = format!("example.com/the-{kind}");
        let with_kind = |command: &'static str| {
            let mut arguments = vec![command, entry.as_str(), "--kind", kind];
            arguments.extend(fields);
            arguments
        };

        let id = home.value_with(&with_kind("add"), first);
        let id = id.trim_end();
        assert_eq!(id.len(), 32, "{kind}: {id}");
        let listed = home.value(&["ls", "example.com"]);
        assert!(
            listed.contains(&format!("{entry}\t{kind}\t{id}\n")),
            "{listed}"
        );
        assert_eq!(
            home.value(&["show", &entry]),
            format!("{first}\n"),
            "{kind}"
        );

        assert_eq!(home.value_with(&with_kind("set"), second), "", "{kind}");
        assert_eq!(
            home.value(&["show", &entry]),
            format!("{second}\n"),
            "{kind}"
        );
        let shown = run(&mut home.kessl(&["show", &entry, "--json"]), "").json();
        assert_eq!(shown["secret"]["kind"], kind);
        assert_eq!(shown["id"], id);

        assert_eq!(home.value(&["rm", &entry]), "", "{kind}");
        assert_eq!(home.run(&["show", &entry]).exit, 3, "{kind}");
    }
}

#[test]
fn the_fields_of_a_kind_and_a_full_secret_as_json_reach_the_vault() {
    let home = Home::serving(&["default"]);

    home.value_with(
        &["add", "example.com/alice", "--username", "alice"],
        "hunter2\n",
    );
    let password = run(
        &mut home.kessl(&["show", "example.com/alice", "--json"]),
        "",
    )
    .json();
    let expected = json!({"kind": "password", "username": "alice", "password": "hunter2"});
    assert_eq!(password["secret"], expected);

    let totp = json!({"kind": "totp", "key": RFC_4226_KEY, "digits": 7, "period": 45, "algorithm": "sha512"});
    let added = home.value_with(&["add", "example.com/otp", "--json"], &totp.to_string());
    let added: Value = serde_json::from_str(&added).unwrap();
    assert_eq!(added["kind"], "totp");
    assert_eq!(added["name"], "otp");
    let shown = run(&mut home.kessl(&["show", "example.com/otp", "--json"]), "").json();
    assert_eq!(shown["secret"], totp);

    let note = json!({"kind": "note", "text": "now a note"});
    let replaced = home.value_with(&["set", "example.com/otp", "--json"], &note.to_string());
    let replaced: Value = serde_json::from_str(&replaced).unwrap();
    assert_eq!(replaced["kind"], "note");
    assert_eq!(home.value(&["show", "example.com/otp"]), "now a note\n");

    let removed = run(&mut home.kessl(&["rm", "example.com/otp", "--json"]), "").json();
    assert_eq!(removed["id"], added["id"]);
    let listed = run(&mut home.kessl(&["ls", "--json"]), "").json();
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["name"], "alice");
}

#[test]
fn a_passkey_that_is_no_credential_is_refused_by_the_server() {
    let home = Home::serving(&["default"]);

    let by_kind = run(
        &mut home.kessl(&["add", "example.com/key", "--kind", "passkey"]),
        "oQEC/w==",
    );
    assert_eq!(by_kind.exit, 1, "{by_kind:?}");

    let secret = r#"{"kind": "passkey", "credential": "oQEC/w=="}"#;
    let as_json = run(
        &mut home.kessl(&["add", "example.com/key", "--json"]),
        secret,
    );
    assert_eq!(as_json.exit, 1, "{as_json:?}");
    // A server without the passkey logic takes no passkey at all.
    let refused = match cfg!(feature = "passkey") {
        true => "invalid_secret",
        false => "no_passkeys",
    };
    assert_eq!(as_json.error()["error"], refused);
    assert_eq!(home.value(&["ls"]), "");
}

#[test]
fn a_secret_of_bytes_that_is_no_base64_is_refused_by_the_server() {
    let home = Home::serving(&["default"]);

    for (kind, value) in [("passkey", "no base64"), ("seed", "oQEC/w==")] {
        let refused = run(
            &mut home.kessl(&["add", "example.com/key", "--kind", kind]),
            value,
        );

        assert_eq!(refused.exit, 1, "{kind}: {refused:?}");
        assert!(
            refused.err.contains("not what the route takes"),
            "{kind}: {refused:?}"
        );
    }
    assert_eq!(home.value(&["ls"]), "");
}

#[test]
fn code_gives_the_next_code_of_a_totp_and_a_hotp_entry() {
    let home = Home::serving(&["default"]);

    home.value_with(&["add", "example.com/hotp", "--kind", "hotp"], RFC_4226_KEY);
    assert_eq!(home.value(&["code", "example.com/hotp"]), "755224\n");
    assert_eq!(home.value(&["code", "example.com/hotp"]), "287082\n");
    let third = run(&mut home.kessl(&["code", "example.com/hotp", "--json"]), "").json();
    assert_eq!(third, json!({"code": "359152"}));

    home.value_with(&["add", "example.com/totp", "--kind", "totp"], RFC_4226_KEY);
    let code = home.value(&["code", "example.com/totp"]);
    assert_eq!(code.len(), 7, "{code}");
    assert!(
        code.trim_end().bytes().all(|byte| byte.is_ascii_digit()),
        "{code}"
    );

    home.value_with(&["add", "example.com/note", "--kind", "note"], "a note");
    let refused = run(&mut home.kessl(&["code", "example.com/note", "--json"]), "");
    assert_eq!(refused.exit, 1);
    assert_eq!(refused.error()["error"], "wrong_kind");
}

#[test]
fn derive_gives_the_same_key_for_the_same_seed_and_context() {
    let home = Home::serving(&["default"]);
    let seed = format!("{}=", "A".repeat(43));
    home.value_with(&["add", "example.com/seed", "--kind", "seed"], &seed);

    let key = home.value(&["derive", "example.com/seed", "ssh"]);
    assert_eq!(key.len(), 65, "{key}");
    assert_eq!(home.value(&["derive", "example.com/seed", "ssh"]), key);
    assert_ne!(home.value(&["derive", "example.com/seed", "git"]), key);

    let short = home.value(&["derive", "example.com/seed", "ssh", "--length", "16"]);
    assert_eq!(short.len(), 33, "{short}");
    let as_json = run(
        &mut home.kessl(&["derive", "example.com/seed", "ssh", "--json"]),
        "",
    );
    assert_eq!(as_json.json(), json!({"key": key.trim_end()}));
}

#[test]
fn gen_has_flags_for_every_recipe() {
    let home = Home::serving(&["default"]);
    let made = |arguments: &[&str]| {
        let mut all = vec!["gen"];
        all.extend(arguments);
        home.value(&all).trim_end().to_owned()
    };

    assert_eq!(made(&[]).len(), 20);
    let digits = made(&["--length", "40", "--sets", "digits"]);
    assert_eq!(digits.len(), 40);
    assert!(digits.bytes().all(|byte| byte.is_ascii_digit()), "{digits}");
    let letters = made(&["--sets", "lowercase,uppercase"]);
    assert!(
        letters.bytes().all(|byte| byte.is_ascii_alphabetic()),
        "{letters}"
    );

    let word = made(&["--recipe", "pronounceable"]);
    assert_eq!(word.len(), 12);
    assert_eq!(
        made(&["--recipe", "pronounceable", "--length", "5"]).len(),
        5
    );

    let masked = made(&["--recipe", "mask", "--mask", "?d?d-?l"]);
    assert_eq!(masked.len(), 4);
    assert_eq!(&masked[2..3], "-");

    assert_eq!(made(&["--recipe", "phrase"]).split('-').count(), 6);
    let phrase = made(&["--recipe", "phrase", "--words", "4", "--separator", "."]);
    assert_eq!(phrase.split('.').count(), 4, "{phrase}");

    assert_eq!(made(&["--recipe", "bip39"]).split(' ').count(), 12);
    assert_eq!(
        made(&["--recipe", "bip39", "--words", "24"])
            .split(' ')
            .count(),
        24
    );

    assert_eq!(made(&["--recipe", "uuid"]).len(), 36);
    let as_json = run(&mut home.kessl(&["gen", "--recipe", "uuid", "--json"]), "").json();
    assert_eq!(as_json["value"].as_str().unwrap().len(), 36);

    assert_eq!(
        home.run(&["gen", "--recipe", "uuid", "--length", "3"]).exit,
        2
    );
    assert_eq!(home.run(&["gen", "--recipe", "mask"]).exit, 2);
    assert_eq!(home.run(&["gen", "--sets", "letters"]).exit, 2);
    assert_eq!(
        home.run(&["gen", "--recipe", "bip39", "--words", "13"])
            .exit,
        1
    );
}

#[test]
fn gen_piped_into_add_stores_the_value_that_show_prints() {
    let home = Home::serving(&["default"]);
    let copy = home.folder.path().join("generated");

    let pipe = r#""$KESSL" gen --length 32 | tee "$COPY" | "$KESSL" add example.com/alice"#;
    let piped = Command::new("sh")
        .args(["-c", pipe])
        .current_dir(home.folder.path())
        .env("XDG_CONFIG_HOME", home.config())
        .env("XDG_RUNTIME_DIR", home.runtime())
        .env("KESSL", KESSL)
        .env("COPY", &copy)
        .output()
        .unwrap();
    assert!(piped.status.success(), "{piped:?}");

    let generated = fs::read_to_string(&copy).unwrap();
    assert_eq!(generated.len(), 33, "{generated}");
    assert_eq!(home.value(&["show", "example.com/alice"]), generated);
}

#[test]
fn each_kind_of_failure_has_its_own_exit_code() {
    let home = Home::serving(&["default"]);
    let first = home.value_with(&["add", "example.com/alice"], "one");
    let second = home.value_with(&["add", "example.com/alice"], "two");
    let ids = [first.trim_end(), second.trim_end()];

    for usage in [
        &["show", "no-site"][..],
        &["show", "example.com/"],
        &["ls", "--no-such-flag"],
        &["no-such-command"],
        &["add", "example.com/empty"],
        &[
            "add",
            "example.com/note",
            "--kind",
            "note",
            "--username",
            "alice",
        ],
        &["status", "--vault", "No Vault"],
    ] {
        let refused = run(&mut home.kessl(usage), "");
        assert_eq!(
            (refused.exit, refused.out.as_str()),
            (2, ""),
            "{usage:?}: {refused:?}"
        );
    }
    let usage = run(&mut home.kessl(&["ls", "--no-such-flag", "--json"]), "");
    assert_eq!((usage.exit, &usage.error()["error"]), (2, &json!("usage")));

    let not_found = home.run(&["show", "example.com/nobody", "--json"]);
    assert_eq!((not_found.exit, not_found.out.as_str()), (3, ""));
    assert_eq!(not_found.error()["error"], "not_found");
    assert_eq!(home.run(&["rm", "other.example/alice"]).exit, 3);

    let more_than_one = home.run(&["show", "example.com/alice"]);
    assert_eq!((more_than_one.exit, more_than_one.out.as_str()), (4, ""));
    assert!(
        ids.iter().all(|id| more_than_one.err.contains(id)),
        "{more_than_one:?}"
    );
    let more_than_one = home.run(&["show", "example.com/alice", "--json"]);
    assert_eq!(more_than_one.exit, 4);
    assert_eq!(more_than_one.error()["error"], "more_than_one");
    let listed = more_than_one.error()["ids"].clone();
    assert_eq!(listed.as_array().unwrap().len(), 2);
    assert!(
        ids.iter()
            .all(|id| listed.as_array().unwrap().contains(&json!(id)))
    );
    assert_eq!(
        home.value(&["show", &format!("example.com/{}", ids[0])]),
        "one\n"
    );
    assert_eq!(
        home.value(&["show", &format!("example.com/{}", ids[1])]),
        "two\n"
    );

    assert_eq!(home.value(&["status"]), "unlocked\n");
    assert_eq!(home.value(&["lock"]), "");
    assert_eq!(home.value(&["status"]), "locked\n");
    assert_eq!(
        home.run(&["status", "--json"]).json(),
        json!({"locked": true})
    );
    let locked = home.run(&["show", &format!("example.com/{}", ids[0]), "--json"]);
    assert_eq!(
        (locked.exit, &locked.error()["error"]),
        (5, &json!("locked"))
    );
    assert_eq!(home.run(&["ls"]).exit, 5);
    assert_eq!(home.value(&["gen", "--recipe", "uuid"]).len(), 37);
    assert_eq!(
        run(&mut home.kessl(&["unlock", "--json"]), PIN).json(),
        json!({"locked": false})
    );
    assert_eq!(home.value(&["status"]), "unlocked\n");

    let wrong_token = run(
        home.kessl(&["status", "--json"])
            .env("KESSL_TOKEN", "wrong"),
        "",
    );
    assert_eq!(
        (wrong_token.exit, &wrong_token.error()["error"]),
        (6, &json!("unauthorized"))
    );
    let no_token = home.run(&["status", "--client-token-file", "/no-folder/own.token"]);
    assert_eq!(no_token.exit, 6, "{no_token:?}");

    let not_paired_there = home.run(&["status", "--server", "http://127.0.0.1:1", "--json"]);
    assert_eq!(
        (not_paired_there.exit, &not_paired_there.error()["error"]),
        (6, &json!("no_token")),
        "the client token of a pairing goes only to the server of that pairing"
    );
    let not_reachable = run(
        home.kessl(&["status", "--server", "http://127.0.0.1:1", "--json"])
            .env("KESSL_TOKEN", "any"),
        "",
    );
    assert_eq!(not_reachable.exit, 7, "{not_reachable:?}");
    assert_eq!(not_reachable.error()["error"], "not_reachable");
    let no_server_of_the_vault = run(
        home.kessl(&["status", "--vault", "work", "--json"])
            .env("KESSL_TOKEN", "any"),
        "",
    );
    assert_eq!(no_server_of_the_vault.exit, 7, "{no_server_of_the_vault:?}");
    let socket_of_work = home.socket("work");
    assert!(
        no_server_of_the_vault
            .err
            .contains(socket_of_work.to_str().unwrap()),
        "{no_server_of_the_vault:?}"
    );
    let no_runtime_folder = run(
        home.kessl(&["status", "--json"])
            .env_remove("XDG_RUNTIME_DIR"),
        "",
    );
    assert_eq!(no_runtime_folder.exit, 7, "{no_runtime_folder:?}");
    assert_eq!(no_runtime_folder.error()["error"], "not_reachable");
    assert!(
        no_runtime_folder.err.contains("XDG_RUNTIME_DIR"),
        "{no_runtime_folder:?}"
    );
}

#[test]
fn the_vault_comes_from_the_flag_then_the_variable_then_the_file_then_the_default() {
    let home = Home::new();
    let project = home.folder.path().join("project");
    let deep = project.join("a/b");
    fs::create_dir_all(&deep).unwrap();
    let vault = |arguments: &[&str], variable: Option<&str>| {
        let mut all = vec!["vault"];
        all.extend(arguments);
        let mut command = home.kessl(&all);
        command.current_dir(&deep);
        if let Some(name) = variable {
            command.env("KESSL_VAULT", name);
        }

        run(&mut command, "")
    };

    assert_eq!(vault(&[], None).out, "default\tthe default\n");
    assert_eq!(vault(&["--json"], None).json()["source"], "default");

    let file = project.join(".kessl");
    fs::write(&file, "work\n").unwrap();
    let from_file = format!("work\tthe file {}\n", file.display());
    assert_eq!(vault(&[], None).out, from_file);
    let expected = json!({"vault": "work", "source": "file", "file": file});
    assert_eq!(vault(&["--json"], None).json(), expected);

    assert_eq!(
        vault(&[], Some("play")).out,
        "play\tthe variable KESSL_VAULT\n"
    );
    assert_eq!(vault(&[], Some("")).out, from_file);
    assert_eq!(
        vault(&["--vault", "home"], Some("play")).out,
        "home\tthe flag --vault\n"
    );

    fs::write(deep.join(".kessl"), "Not A Name\n").unwrap();
    assert_eq!(vault(&[], None).exit, 2);
}

#[test]
fn a_vault_name_alone_finds_the_server_and_the_client_token_of_that_vault() {
    let home = Home::serving(&["default", "work"]);

    home.value_with(&["add", "example.com/alice", "--vault", "work"], "of work");
    assert_eq!(home.value(&["ls"]), "");
    let by_variable = run(
        home.kessl(&["show", "example.com/alice"])
            .env("KESSL_VAULT", "work"),
        "",
    );
    assert_eq!(by_variable.out, "of work\n", "{by_variable:?}");
    fs::write(home.folder.path().join(".kessl"), "work\n").unwrap();
    assert_eq!(home.value(&["show", "example.com/alice"]), "of work\n");
    assert_eq!(
        home.run(&["show", "example.com/alice", "--vault", "default"])
            .exit,
        3
    );
}

#[test]
fn the_user_makes_lists_and_removes_a_service_key() {
    let home = Home::serving(&["default"]);
    assert_eq!(home.value(&["service-key", "ls"]), "");

    let key = home.value(&["service-key", "add", "ci"]);
    assert!(key.starts_with("AGE-SECRET-KEY-PQ-1"), "the key alone");
    let made = home.run(&[
        "service-key",
        "add",
        "deploy",
        "--access",
        "write",
        "--json",
    ]);
    let made = made.json();
    let deploy_id = made["id"].as_str().unwrap();
    assert_eq!(made["name"], "deploy");
    assert_eq!(made["access"], "write");
    assert!(
        made["key"]
            .as_str()
            .unwrap()
            .starts_with("AGE-SECRET-KEY-PQ-1")
    );

    let listed = home.value(&["service-key", "ls"]);
    let lines: Vec<&str> = listed.lines().collect();
    assert_eq!(lines.len(), 2, "{listed}");
    assert!(lines[0].starts_with("ci\tread\t"), "{listed}");
    assert_eq!(lines[1], format!("deploy\twrite\t{deploy_id}"));
    let listed = home.run(&["service-key", "ls", "--json"]).json();
    assert_eq!(listed[0]["name"], "ci");
    assert_eq!(listed[0]["key"], Value::Null, "a list shows no key");

    let taken = home.run(&["service-key", "add", "ci", "--json"]);
    assert_eq!(
        (taken.exit, &taken.error()["error"]),
        (1, &json!("name_taken"))
    );
    let no_access = home.run(&["service-key", "add", "other", "--access", "admin"]);
    assert_eq!(no_access.exit, 2, "{no_access:?}");

    assert_eq!(home.value(&["service-key", "rm", "ci"]), "");
    let removed = home.run(&["service-key", "rm", deploy_id, "--json"]).json();
    assert_eq!(removed["name"], "deploy");
    assert_eq!(home.value(&["service-key", "ls"]), "");
    let none = home.run(&["service-key", "rm", "ci", "--json"]);
    assert_eq!(
        (none.exit, &none.error()["error"]),
        (3, &json!("not_found"))
    );
}

#[test]
fn a_new_service_key_that_the_user_cancels_gives_exit_code_5_and_no_key() {
    let mut home = Home::new();
    home.serve_with_pinentry("default", "pinentry-cancels");

    let refused = home.run(&["service-key", "add", "ci", "--json"]);

    assert_eq!(
        (
            refused.exit,
            refused.out.as_str(),
            &refused.error()["error"]
        ),
        (5, "", &json!("not_confirmed"))
    );
    assert_eq!(home.value(&["status"]), "unlocked\n");
    assert_eq!(home.value(&["service-key", "ls"]), "");
}

#[test]
fn with_a_server_that_has_no_prompt_service_key_add_reads_the_pin_from_the_standard_input() {
    let mut home = Home::new();
    home.serve_with_pinentry("default", "no-such-pinentry");

    let no_pin = home.run(&["service-key", "add", "ci"]);
    assert_eq!((no_pin.exit, no_pin.out.as_str()), (2, ""), "{no_pin:?}");
    assert!(no_pin.err.contains("holds no PIN"), "{no_pin:?}");
    let mut wrong_pin = home.kessl(&["service-key", "add", "ci", "--json"]);
    let wrong_pin = run(&mut wrong_pin, "4321\n");
    assert_eq!(
        (wrong_pin.exit, &wrong_pin.error()["error"]),
        (1, &json!("wrong_pin"))
    );
    // A PIN in the variable confirms nothing: the user types it for each key.
    let mut from_variable = home.kessl(&["service-key", "add", "ci"]);
    from_variable.env("KESSL_PIN", PIN);
    assert_eq!(run(&mut from_variable, "").exit, 2);

    let key = home.value_with(&["service-key", "add", "ci"], &format!("{PIN}\n"));

    assert!(key.starts_with("AGE-SECRET-KEY-PQ-1"), "{key}");
    let listed = home.value(&["service-key", "ls"]);
    assert!(listed.starts_with("ci\tread\t"), "{listed}");
}

#[test]
fn a_service_key_in_the_variable_works_on_a_locked_server_and_wins_over_the_client_token() {
    let home = Home::serving(&["default"]);
    home.value_with(&["add", "example.com/alice"], "hunter2");
    let read_key = home.value(&["service-key", "add", "reader"]);
    let write_key = home.value(&["service-key", "add", "writer", "--access", "write"]);
    let agent = |key: &str, arguments: &[&str], stdin: &str| {
        let mut command = home.kessl(arguments);
        command.env("KESSL_SERVICE_KEY", key.trim());

        run(&mut command, stdin)
    };

    assert_eq!(home.value(&["lock"]), "");
    assert_eq!(home.run(&["show", "example.com/alice"]).exit, 5);
    let shown = agent(&read_key, &["show", "example.com/alice"], "");
    assert_eq!(
        (shown.exit, shown.out.as_str(), shown.err.as_str()),
        (0, "hunter2\n", "")
    );
    let listed = agent(&read_key, &["ls", "example.com"], "");
    assert!(
        listed.out.starts_with("example.com/alice\tpassword\t"),
        "{listed:?}"
    );
    assert_eq!(
        agent(&read_key, &["gen", "--recipe", "uuid"], "").out.len(),
        37
    );

    // The server stays locked: the agent sees it, and the client token opens no entry.
    assert_eq!(agent(&read_key, &["status"], "").out, "locked\n");
    assert_eq!(home.run(&["show", "example.com/alice"]).exit, 5);

    // The access `read` adds, replaces, and removes no entry, and the access `write` does.
    for arguments in [
        &["add", "example.com/bob", "--json"][..],
        &["set", "example.com/alice", "--json"],
        &["rm", "example.com/alice", "--json"],
    ] {
        let refused = agent(
            &read_key,
            arguments,
            "{\"kind\": \"note\", \"text\": \"no\"}",
        );
        assert_eq!(
            (refused.exit, &refused.error()["error"]),
            (6, &json!("unauthorized")),
            "{arguments:?}"
        );
    }
    assert_eq!(
        agent(&write_key, &["add", "example.com/bob"], "of bob").exit,
        0
    );
    assert_eq!(
        agent(&write_key, &["set", "example.com/bob"], "changed").exit,
        0
    );
    assert_eq!(
        agent(&read_key, &["show", "example.com/bob"], "").out,
        "changed\n"
    );
    assert_eq!(agent(&write_key, &["rm", "example.com/bob"], "").exit, 0);
    assert_eq!(agent(&write_key, &["show", "example.com/bob"], "").exit, 3);

    // The service key wins over the client token of the file, of the variable, and of the flag.
    // So a command of the user fails, and `unlock` reads no PIN and unlocks nothing.
    let own_token = home.token_file("default");
    for arguments in [
        &["unlock"][..],
        &["lock"],
        &["service-key", "ls"],
        &["service-key", "add", "more"],
        &["unlock", "--client-token-file", own_token.to_str().unwrap()],
    ] {
        let mut command = home.kessl(arguments);
        command
            .env("KESSL_SERVICE_KEY", write_key.trim())
            .env("KESSL_TOKEN", home.token("default"));
        let refused = run(&mut command, "a PIN that nothing reads\n");
        assert_eq!(
            (refused.exit, refused.out.as_str()),
            (6, ""),
            "{arguments:?}"
        );
    }
    assert_eq!(home.value(&["status"]), "locked\n");

    // An agent has no file of the server: the socket of the vault and the service key are enough.
    let mut no_files = home.kessl(&["show", "example.com/alice"]);
    no_files
        .env("XDG_CONFIG_HOME", "/no-config-home")
        .env("KESSL_SERVICE_KEY", read_key.trim());
    assert_eq!(run(&mut no_files, "").out, "hunter2\n");

    // A lock does not stop a service key, and removing it does.
    assert_eq!(home.value_with(&["unlock"], PIN), "");
    assert_eq!(home.value(&["service-key", "rm", "reader"]), "");
    assert_eq!(home.value(&["lock"]), "");
    let removed = agent(&read_key, &["show", "example.com/alice", "--json"], "");
    assert_eq!(
        (removed.exit, &removed.error()["error"]),
        (6, &json!("unauthorized"))
    );
    assert_eq!(
        agent(&write_key, &["show", "example.com/alice"], "").out,
        "hunter2\n"
    );
}

#[test]
fn the_flags_win_over_the_variables_and_the_variables_over_the_socket_and_the_file_of_the_vault() {
    let mut home = Home::new();
    let address = home.serve_with_a_tcp_address("default");
    home.serve("work");
    let token = home.token("default");
    let nowhere = "http://127.0.0.1:1";

    // The client token of a pairing over the socket goes to no TCP address, so these give it.
    let by_variable = run(
        home.kessl(&["status"])
            .env("KESSL_SERVER", nowhere)
            .env("KESSL_TOKEN", &token),
        "",
    );
    assert_eq!(by_variable.exit, 7, "{by_variable:?}");
    let by_flag = run(
        home.kessl(&["status", "--server", &address])
            .env("KESSL_SERVER", nowhere)
            .env("KESSL_TOKEN", &token),
        "",
    );
    assert_eq!(by_flag.out, "unlocked\n", "{by_flag:?}");

    let work_token = home.token_file("work");
    let other_token = home.run(&[
        "status",
        "--client-token-file",
        work_token.to_str().unwrap(),
    ]);
    assert_eq!(other_token.exit, 6, "{other_token:?}");
    let own_token = home.token_file("default");
    let by_flag = run(
        home.kessl(&["status", "--client-token-file", own_token.to_str().unwrap()])
            .env("KESSL_TOKEN", "wrong"),
        "",
    );
    assert_eq!(by_flag.out, "unlocked\n", "{by_flag:?}");

    let no_files = run(
        home.kessl(&["status"])
            .env("XDG_CONFIG_HOME", "/no-config-home")
            .env("KESSL_SERVER", &address)
            .env("KESSL_TOKEN", &token),
        "",
    );
    assert_eq!(no_files.out, "unlocked\n", "{no_files:?}");
}

#[test]
fn a_server_starts_locked_until_an_unlock_gives_the_pin() {
    let mut home = Home::new();
    for vault in ["default", "work"] {
        let init = home.server_command("init", vault).output().unwrap();
        assert!(init.status.success(), "init of {vault}");
    }
    let mut server = home.server_command("run", "default");
    server.env_remove("KESSL_PIN");
    home.run_server("default", server);
    let server = home.server_command("run", "work");
    home.run_server("work", server);

    assert_eq!(home.value(&["status"]), "locked\n");
    assert_eq!(home.value(&["--vault", "work", "status"]), "unlocked\n");
    let none = home.run(&["unlock", "--json"]);
    assert_eq!((none.exit, &none.error()["error"]), (2, &json!("usage")));
    let wrong = run(&mut home.kessl(&["unlock", "--json"]), "4321\n");
    assert_eq!(
        (wrong.exit, &wrong.error()["error"]),
        (1, &json!("wrong_pin"))
    );
    assert_eq!(home.value(&["status"]), "locked\n");
    assert_eq!(home.value_with(&["unlock"], PIN), "");
    assert_eq!(home.value(&["status"]), "unlocked\n");
    assert_eq!(
        home.run(&["unlock", "--json"]).json(),
        json!({"locked": false}),
        "an unlock of an unlocked server needs no PIN"
    );

    assert_eq!(home.value(&["lock"]), "");
    let mut by_variable = home.kessl(&["unlock", "--json"]);
    by_variable.env("KESSL_PIN", PIN);
    assert_eq!(run(&mut by_variable, "").json(), json!({"locked": false}));
    assert_eq!(home.value(&["status"]), "unlocked\n");
}

#[test]
fn a_proxy_of_the_environment_gets_no_request_of_the_client() {
    let home = Home::serving(&["default"]);
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_address = format!("http://{}", proxy.local_addr().unwrap());

    let mut status = home.kessl(&["status"]);
    for variable in ["ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY"] {
        status.env(variable, &proxy_address);
    }
    status.env_remove("NO_PROXY").env_remove("no_proxy");
    let ran = run(&mut status, "");

    assert_eq!(ran.out, "unlocked\n", "{ran:?}");
    proxy.set_nonblocking(true).unwrap();
    assert!(proxy.accept().is_err(), "the proxy got a request");
}

#[test]
fn a_secret_that_the_server_cannot_read_stays_out_of_the_error() {
    let home = Home::serving(&["default"]);
    home.value_with(&["add", "example.com/pin", "--kind", "note"], "a note");

    for command in ["add", "set"] {
        for secret in [r#""hunter2""#, r#"{"kind": "note", "text": 271828}"#] {
            let refused = run(
                &mut home.kessl(&[command, "example.com/pin", "--json"]),
                secret,
            );

            assert_eq!((refused.exit, refused.out.as_str()), (1, ""), "{refused:?}");
            assert_eq!(refused.error()["error"], "bad_request");
            assert!(!refused.err.contains("hunter2"), "{refused:?}");
            assert!(!refused.err.contains("271828"), "{refused:?}");
        }
    }
}

#[test]
fn status_says_when_the_server_locks_itself_and_an_idle_server_is_locked() {
    let mut home = Home::new();
    for vault in ["default", "work"] {
        let init = home.server_command("init", vault).output().unwrap();
        assert!(init.status.success(), "init of {vault}");
    }
    let mut server = home.server_command("run", "default");
    server.args(["--lock-after", "1h"]);
    home.run_server("default", server);
    let mut server = home.server_command("run", "work");
    server.args(["--lock-after", "1s"]);
    home.run_server("work", server);

    let status = home.value(&["status"]);
    let time_left = status.strip_prefix("unlocked\tlocks in ");
    assert!(
        time_left.is_some_and(|left| left == "1h\n" || left.starts_with("59m ")),
        "{status}"
    );
    let status = home.run(&["status", "--json"]).json();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let time_left = status["locks_at"].as_u64().unwrap() - now.as_secs();
    assert_eq!(status["locked"], false);
    assert!((60 * 60 - 30..=60 * 60).contains(&time_left), "{status}");

    sleep(Duration::from_secs(2));
    assert_eq!(home.value(&["--vault", "work", "status"]), "locked\n");
    assert_eq!(home.run(&["--vault", "work", "ls"]).exit, 5);
}

#[test]
fn settings_prints_every_setting_of_each_program_with_its_value_and_the_place_it_came_from() {
    let home = Home::new();
    let default = home.config().join("kessl/default");
    let work = home.config().join("kessl/work");
    fs::create_dir_all(&default).unwrap();
    let config_file = default.join("config.toml");
    let config = "store = \"memory:///\"\nlisten = \"127.0.0.1:7400\"\nserver = \"http://127.0.0.1:7400/\"\n";
    fs::write(&config_file, config).unwrap();
    let vault_file = home.folder.path().join(".kessl");
    fs::write(&vault_file, "work\n").unwrap();
    let settings = |json: &[&str]| {
        let flags = ["settings", "--client-token-file", "/own/client.token"];
        let mut command = home.kessl(&[&flags, json].concat());
        command.env("KESSL_LISTEN", "127.0.0.1:7500");

        run(&mut command, "")
    };

    let ran = settings(&[]);
    let config_file = config_file.display();
    let lines = [
        "kessl-server\tvault\tdefault\tthe default".to_owned(),
        format!("kessl-server\tdir\t{}\tthe default", default.display()),
        format!("kessl-server\tstore\tmemory:///\tthe file {config_file}"),
        "kessl-server\tlisten\t127.0.0.1:7500\tthe variable KESSL_LISTEN".to_owned(),
        "kessl-server\tlock-after\t10m\tthe default".to_owned(),
        "kessl-server\tpinentry\tpinentry\tthe default".to_owned(),
        "kessl-bridge\tvault\tdefault\tthe default".to_owned(),
        format!("kessl-bridge\tdir\t{}\tthe default", default.display()),
        format!("kessl-bridge\tserver\thttp://127.0.0.1:7400\tthe file {config_file}"),
        "kessl-bridge\tbridge-token-file\t\tno value: no flag, no variable, and no config file gives `bridge-token-file`, so the pairing gives the client token"
            .to_owned(),
        format!("kessl\tvault\twork\tthe file {}", vault_file.display()),
        format!("kessl\tdir\t{}\tthe default", work.display()),
        format!(
            "kessl\tserver\t{}\tthe default",
            home.socket("work").display()
        ),
        "kessl\tclient-token-file\t/own/client.token\tthe flag --client-token-file".to_owned(),
    ];
    assert_eq!((ran.exit, ran.err.as_str()), (0, ""), "{ran:?}");
    assert_eq!(ran.out, lines.join("\n") + "\n");

    let json = settings(&["--json"]).json();
    assert_eq!(json.as_array().unwrap().len(), lines.len());
    assert_eq!(
        json[2],
        json!({
            "program": "kessl-server",
            "name": "store",
            "value": "memory:///",
            "source": "file",
            "file": config_file.to_string(),
            "reason": null,
            "variable": "KESSL_STORE",
        })
    );
    assert_eq!(json[3]["source"], "variable");
    assert_eq!(json[12]["source"], "default");
    assert_eq!(json[13]["source"], "flag");
}

#[test]
fn settings_prints_a_setting_with_no_value_and_the_reason() {
    let home = Home::new();
    let mut settings = home.kessl(&["settings"]);
    settings.env_remove("XDG_DATA_HOME").env_remove("HOME");

    let ran = run(&mut settings, "");

    assert_eq!((ran.exit, ran.err.as_str()), (0, ""), "{ran:?}");
    assert!(
        ran.out
            .contains("kessl-server\tstore\t\tno value: HOME is not set\n"),
        "{ran:?}"
    );
    let socket = home.socket("default");
    let server = format!("kessl\tserver\t{}\tthe default\n", socket.display());
    assert!(ran.out.contains(&server), "{ran:?}");
}

#[test]
fn the_config_file_in_the_folder_of_the_vault_finds_the_server_and_the_client_token() {
    let mut home = Home::new();
    let address = home.serve_with_a_tcp_address("default");
    let token = home.token("default");
    let own = home.folder.path().join("own");
    fs::create_dir(&own).unwrap();
    let config = format!(
        "server = \"{}\"\nclient-token-file = \"{}\"\n",
        address,
        home.token_file("default").display()
    );
    fs::write(own.join("config.toml"), config).unwrap();
    let own = own.to_str().unwrap();
    let in_own = |variable: &str, value: &str| {
        let mut command = home.kessl(&["status", "--dir", own]);
        command.env(variable, value);

        run(&mut command, "")
    };

    assert_eq!(home.value(&["status", "--dir", own]), "unlocked\n");
    let by_variable = run(
        home.kessl(&["status"])
            .env("XDG_CONFIG_HOME", "/no-config-home")
            .env("KESSL_DIR", own),
        "",
    );
    assert_eq!(by_variable.out, "unlocked\n", "{by_variable:?}");

    let other_server = in_own("KESSL_SERVER", "http://127.0.0.1:1");
    assert_eq!(other_server.exit, 7, "{other_server:?}");
    let other_token_file = in_own("KESSL_CLIENT_TOKEN_FILE", "/no-folder/own.token");
    assert_eq!(other_token_file.exit, 6, "{other_token_file:?}");
    let token_in_variable = run(
        home.kessl(&["status", "--dir", own])
            .env("KESSL_CLIENT_TOKEN_FILE", "/no-folder/own.token")
            .env("KESSL_TOKEN", &token),
        "",
    );
    assert_eq!(token_in_variable.out, "unlocked\n", "{token_in_variable:?}");
}

#[test]
fn a_config_file_with_a_mistake_is_a_usage_failure_that_names_the_file() {
    let home = Home::new();
    let config_file = home.vault_file("default", "config.toml");
    fs::create_dir_all(config_file.parent().unwrap()).unwrap();
    fs::write(&config_file, "sever = \"http://127.0.0.1:1\"\n").unwrap();

    for command in ["status", "settings", "vault"] {
        let refused = home.run(&[command, "--json"]);

        assert_eq!((refused.exit, refused.out.as_str()), (2, ""), "{refused:?}");
        assert_eq!(refused.error()["error"], "usage");
        let message = refused.error()["message"].as_str().unwrap().to_owned();
        assert!(
            message.starts_with(config_file.to_str().unwrap()),
            "{message}"
        );
        assert!(message.contains("`sever` is no setting"), "{message}");
    }
}

#[test]
fn the_flags_of_every_command_are_the_settings_of_the_client() {
    for command in ["status", "settings"] {
        let help = Command::new(KESSL)
            .args([command, "--help"])
            .output()
            .unwrap();
        let help = String::from_utf8(help.stdout).unwrap();

        for setting in Setting::ALL {
            let of_the_client = setting.programs().contains(&Program::Client);
            let flag = format!("{} <", setting.flag());
            assert_eq!(
                help.contains(&flag),
                of_the_client,
                "{command} {flag}: {help}"
            );
        }
    }

    let help = Command::new(KESSL).arg("--help").output().unwrap();
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(help.contains("KESSL_<NAME>"), "{help}");
}

#[test]
fn a_client_on_the_machine_of_its_server_pairs_itself_over_the_socket_once() {
    let mut home = Home::new();
    home.init("default");
    home.servers
        .push(home.server_command("run", "default").spawn().unwrap());
    let socket = home.socket("default");
    wait_for_the_server(|| UnixStream::connect(&socket).is_ok());
    assert!(!home.pairing_file("default").exists());

    assert_eq!(home.value(&["status"]), "unlocked\n");
    let pairing = home.pairing("default");
    assert_eq!(pairing["server"], Value::Null, "{pairing}");
    assert_eq!(pairing["name"], "kessl");
    assert_eq!(pairing["access"], "full");
    assert_eq!(pairing["token"].as_str().unwrap().len(), 80, "{pairing}");
    let file = home.pairing_file("default");
    let mode = fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let folder = fs::metadata(file.parent().unwrap()).unwrap().permissions();
    assert_eq!(folder.mode() & 0o777, 0o700);
    let files: Vec<_> = fs::read_dir(home.config().join("kessl/default"))
        .unwrap()
        .map(|file| file.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(
        !files.iter().any(|file| file.ends_with(".token")),
        "{files:?}"
    );

    assert_eq!(home.value(&["status"]), "unlocked\n");
    let listed = home.value(&["clients"]);
    let rows: Vec<&str> = listed
        .lines()
        .map(|line| line.split_once('\t').unwrap().1)
        .collect();
    assert_eq!(
        rows,
        ["kessl\tfull\tpaired"],
        "a second command pairs no second time"
    );

    let no_address = home.run(&["clients", "add", "phone", "--access", "full", "--json"]);
    assert_eq!(
        (no_address.exit, &no_address.error()["error"]),
        (2, &json!("usage")),
        "a pairing URL needs an address that a client of another machine reaches"
    );
}

#[test]
fn a_client_on_another_machine_pairs_with_a_url_alone() {
    let mut home = Home::new();
    let tcp_address = home.serve_with_a_tcp_address("default");
    let url = home.value(&[
        "clients",
        "add",
        "phone",
        "--access",
        "full",
        "--address",
        &tcp_address,
    ]);
    let url = url.trim();
    let other_machine = tempfile::tempdir().unwrap();
    let on_the_other_machine = |arguments: &[&str]| {
        let mut command = home.kessl(arguments);
        command
            .env("XDG_CONFIG_HOME", other_machine.path().join("config"))
            .env("XDG_RUNTIME_DIR", other_machine.path().join("runtime"));

        run(&mut command, "")
    };

    assert!(url.starts_with(&format!("{tcp_address}/#")), "{url}");
    let not_paired = on_the_other_machine(&["status", "--json"]);
    assert_eq!(
        not_paired.exit, 7,
        "no server of its own user: {not_paired:?}"
    );

    let paired = on_the_other_machine(&["pair", url, "--json"]);
    assert_eq!(paired.exit, 0, "{paired:?}");
    assert_eq!(paired.json()["server"], tcp_address);
    assert_eq!(
        paired.json().get("token"),
        None,
        "the answer of pair shows no client token"
    );
    let status = on_the_other_machine(&["status"]);
    assert_eq!(status.out, "unlocked\n", "{status:?}");
    assert!(
        other_machine
            .path()
            .join("config/kessl-client/default/kessl.json")
            .is_file()
    );
    assert!(!other_machine.path().join("config/kessl").exists());

    let again = on_the_other_machine(&["pair", url, "--vault", "work", "--json"]);
    assert_eq!(
        (again.exit, &again.error()["error"]),
        (1, &json!("wrong_code")),
        "a pairing URL works once"
    );
    for not_a_url in [
        "",
        "no-url",
        "http://127.0.0.1:7377",
        "ftp://host/#s3cret",
        "http://host/#",
    ] {
        let refused = on_the_other_machine(&["pair", not_a_url, "--json"]);
        assert_eq!(refused.exit, 2, "{not_a_url:?}: {refused:?}");
        assert!(
            !refused.err.contains("s3cret"),
            "{not_a_url:?}: {refused:?}"
        );
    }
    let nobody = on_the_other_machine(&["pair", "http://127.0.0.1:1/#00", "--json"]);
    assert_eq!(nobody.exit, 7, "{nobody:?}");
}

#[test]
fn clients_lists_adds_and_removes_the_clients_of_the_server() {
    let mut home = Home::new();
    let tcp_address = home.serve_with_a_tcp_address("default");
    let other_machine = tempfile::tempdir().unwrap();
    let phone = |arguments: &[&str]| {
        let mut command = home.kessl(arguments);
        command.env("XDG_CONFIG_HOME", other_machine.path());

        run(&mut command, "")
    };

    let added = home.run(&[
        "clients",
        "add",
        "phone",
        "--access",
        "sign",
        "--address",
        &tcp_address,
        "--json",
    ]);
    let made = added.json();
    let url = made["url"].as_str().unwrap();
    assert_eq!(
        url,
        format!("{tcp_address}/#{}", made["code"].as_str().unwrap())
    );
    assert_eq!(made["access"], "sign");
    home.value(&[
        "clients",
        "add",
        "watch",
        "--access",
        "sign",
        "--address",
        &tcp_address,
    ]);

    let listed = home.value(&["clients"]);
    let lines: Vec<Vec<&str>> = listed
        .lines()
        .map(|line| line.split('\t').collect())
        .collect();
    let rows: Vec<&[&str]> = lines.iter().map(|line| &line[1..]).collect();
    assert_eq!(
        rows,
        [
            &["kessl", "full", "paired"][..],
            &["phone", "sign", "waiting"],
            &["watch", "sign", "waiting"],
        ]
    );

    assert_eq!(phone(&["pair", url]).exit, 0);
    assert_eq!(phone(&["status"]).out, "unlocked\n");
    let refused = phone(&["ls", "--json"]);
    assert_eq!(
        (refused.exit, &refused.error()["error"]),
        (6, &json!("unauthorized")),
        "the access `sign` gives no entry"
    );
    assert_eq!(phone(&["clients"]).exit, 6);

    assert_eq!(home.value(&["clients", "rm", "phone"]), "");
    let removed = phone(&["status", "--json"]);
    assert_eq!(
        (removed.exit, &removed.error()["error"]),
        (6, &json!("unauthorized")),
        "a removed client stops working at once"
    );
    let gone = home.run(&["clients", "rm", "phone", "--json"]);
    assert_eq!(
        (gone.exit, &gone.error()["error"]),
        (3, &json!("not_found"))
    );

    let watch_id = &lines[2][0];
    assert_eq!(home.value(&["clients", "rm", watch_id]), "");
    let listed = home.run(&["clients", "--json"]).json();
    assert_eq!(listed.as_array().unwrap().len(), 1, "{listed}");
    assert_eq!(listed[0]["name"], "kessl");
}
