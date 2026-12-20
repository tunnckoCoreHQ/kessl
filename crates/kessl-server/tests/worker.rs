//! The Worker on the local Workers runtime: `wrangler dev` builds the crate and runs it on
//! `workerd`, with an R2 bucket and a Durable Object that keep their state in a folder.

use std::fs;
use std::net::TcpListener;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use aws_lc_rs::signature;
use serde_json::{Value as Json, json};
use soft_fido2_crypto::ecdh::KeyPair;
use soft_fido2_crypto::pin_protocol::v2;
use soft_fido2_ctap::cbor::{self, Value};

const SERVER_KEY_SECRET: &str = "KESSL_SERVER_KEY";
const INIT_TOKEN_SECRET: &str = "KESSL_INIT_TOKEN";
const INIT_TOKEN: &str = "the-init-token";

/// The first start compiles the crate for `wasm32-unknown-unknown`.
const START_TIMEOUT: Duration = Duration::from_secs(20 * 60);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

const SITE: &str = "example.com";
const CLIENT_DATA_HASH: [u8; 32] = [0x22; 32];
const PRF_INPUT: [u8; 32] = [0x33; 32];

const MAKE_CREDENTIAL: u8 = 0x01;
const GET_ASSERTION: u8 = 0x02;
const CLIENT_PIN: u8 = 0x06;
const GET_KEY_AGREEMENT: i128 = 2;
const PIN_UV_PROTOCOL: i128 = 2;
const CTAP_SUCCESS: u8 = 0x00;

const ML_DSA_65: i128 = -49;
/// The bytes of a COSE key of ML-DSA-65 before its public key of 1952 bytes.
const ML_DSA_65_COSE_KEY_START: [u8; 10] =
    [0xa3, 0x01, 0x07, 0x03, 0x38, 0x30, 0x20, 0x59, 0x07, 0xa0];
const ML_DSA_65_PUBLIC_KEY_LENGTH: usize = 1952;

fn int(value: i128) -> Value {
    Value::Integer(value)
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn field<'a>(map: &'a Value, key: &Value) -> &'a Value {
    let Value::Map(fields) = map else {
        panic!("not a map: {map:?}");
    };

    fields
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
        .unwrap_or_else(|| panic!("no field {key:?} in {map:?}"))
}

fn bytes(value: &Value) -> &[u8] {
    let Value::Bytes(bytes) = value else {
        panic!("not bytes: {value:?}");
    };

    bytes
}

/// A passkey as the website keeps it.
struct Passkey {
    credential_id: Vec<u8>,
    public_key: Vec<u8>,
}

impl Passkey {
    /// Whether the signature of a login is one of this passkey, by a verifier that is not kessl.
    fn signed(&self, login: &Login) -> bool {
        let message = [login.auth_data.as_slice(), &CLIENT_DATA_HASH].concat();

        signature::UnparsedPublicKey::new(&signature::ML_DSA_65, &self.public_key)
            .verify(&message, &login.signature)
            .is_ok()
    }
}

/// A login as the website sees it.
struct Login {
    credential_id: Vec<u8>,
    auth_data: Vec<u8>,
    signature: Vec<u8>,
    /// The PRF output, for a login that gave a PRF input.
    prf_output: Option<Vec<u8>>,
}

/// Writes `wrangler.toml` into the folder, with the build command that adds passkeys. The
/// `wrangler.toml` of the crate builds no passkeys, and the user who deploys turns them on.
fn config_with_passkeys(folder: &Path) -> PathBuf {
    let crate_folder = Path::new(env!("CARGO_MANIFEST_DIR"));
    let config = fs::read_to_string(crate_folder.join("wrangler.toml")).unwrap();
    let main = "main = \"build/index.js\"";
    let command = "command = \"worker-build --release\"";
    assert!(config.contains(main) && config.contains(command));

    let build = format!(
        "cwd = \"{}\"\nwatch_dir = \"{}\"\ncommand = \"worker-build --release -- --features passkey\"",
        crate_folder.display(),
        crate_folder.join("src").display(),
    );
    let config = config
        .replace(
            main,
            &format!(
                "main = \"{}\"",
                crate_folder.join("build/index.js").display()
            ),
        )
        .replace(command, &build);

    let path = folder.join("wrangler.toml");
    fs::write(&path, config).unwrap();
    path
}

/// One run of `wrangler dev`: the Worker on the local runtime.
struct Worker {
    wrangler: Child,
    address: String,
    agent: ureq::Agent,
    /// The client token of a client with the access `full`, once one paired.
    full_token: String,
    /// The client token of a client with the access `sign`, the bridge, once one paired.
    sign_token: String,
}

impl Worker {
    /// Starts the Worker with these secrets. The folder keeps the R2 bucket between two starts.
    fn start(state: &Path, secrets: &[(&str, &str)]) -> Self {
        let port = TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .unwrap()
            .port();

        let mut wrangler = Command::new("wrangler");
        wrangler
            .args(["dev", "--ip", "127.0.0.1", "--port", &port.to_string()])
            .arg("--config")
            .arg(config_with_passkeys(state))
            .arg("--persist-to")
            .arg(state)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .env("WRANGLER_SEND_METRICS", "false")
            .stdin(Stdio::null())
            // `wrangler` starts `workerd`. One process group stops them together.
            .process_group(0);
        for (name, secret) in secrets {
            wrangler.args(["--var", &format!("{name}:{secret}")]);
        }

        let config = ureq::Agent::config_builder()
            .timeout_global(Some(REQUEST_TIMEOUT))
            .http_status_as_error(false)
            .proxy(None)
            .build();
        let mut worker = Self {
            wrangler: wrangler.spawn().expect("`wrangler` is on the PATH"),
            address: format!("http://127.0.0.1:{port}"),
            agent: ureq::Agent::new_with_config(config),
            full_token: String::new(),
            sign_token: String::new(),
        };
        worker.wait_for_an_answer();

        worker
    }

    fn wait_for_an_answer(&mut self) {
        let url = format!("{}/v1/status", self.address);
        let started = Instant::now();

        while self.agent.get(&url).call().is_err() {
            let stopped = self.wrangler.try_wait().unwrap();
            assert_eq!(stopped, None, "`wrangler` stopped");
            assert!(
                started.elapsed() < START_TIMEOUT,
                "the Worker gave no answer"
            );
            thread::sleep(Duration::from_millis(500));
        }
    }

    /// Sends one request with a token, and gives the status and the body of the answer.
    fn send(&self, method: &str, path: &str, token: &str, body: Option<&[u8]>) -> (u16, Vec<u8>) {
        let url = format!("{}{path}", self.address);
        let authorization = format!("Bearer {token}");

        let answer = match (method, body) {
            ("GET", None) => self
                .agent
                .get(&url)
                .header("Authorization", &authorization)
                .call(),
            ("POST", None) => self
                .agent
                .post(&url)
                .header("Authorization", &authorization)
                .send_empty(),
            ("POST", Some(body)) => self
                .agent
                .post(&url)
                .header("Authorization", &authorization)
                .send(body),
            other => panic!("a request that no test sends: {other:?}"),
        };
        let mut answer = answer.unwrap();

        (
            answer.status().as_u16(),
            answer.body_mut().read_to_vec().unwrap(),
        )
    }

    /// Sends a pairing code, as a new client does, and gives the client token that pairing gives.
    fn pair(&self, code: &str, access: &str) -> String {
        let url = format!("{}/v1/pair", self.address);
        let body = json!({"code": code}).to_string();

        let mut answer = self.agent.post(&url).send(body).unwrap();
        let paired: Json =
            serde_json::from_slice(&answer.body_mut().read_to_vec().unwrap()).unwrap();
        assert_eq!(answer.status().as_u16(), 200, "{paired}");
        assert_eq!(paired["access"], access);

        paired["token"].as_str().unwrap().to_owned()
    }

    /// Sends one request as a client with the access `full` does, with its client token and JSON.
    fn json(&self, method: &str, path: &str, body: Option<Json>) -> (u16, Json) {
        let body = body.map(|body| body.to_string());
        let body = body.as_ref().map(|body| body.as_bytes());

        let (status, answer) = self.send(method, path, &self.full_token, body);

        (
            status,
            serde_json::from_slice(&answer).unwrap_or(Json::Null),
        )
    }

    /// Sends one CTAP command as the bridge does, with its client token, and gives the CBOR data
    /// of the answer.
    fn ctap(&self, command: u8, parameters: Value) -> Value {
        let request = [&[command], cbor::encode(&parameters).unwrap().as_slice()].concat();

        let (status, answer) = self.send("POST", "/v1/ctap", &self.sign_token, Some(&request));
        assert_eq!(status, 200);
        assert_eq!(answer[0], CTAP_SUCCESS, "the CTAP status of {command:#04x}");

        cbor::decode(&answer[1..]).unwrap()
    }

    /// Makes an ML-DSA-65 passkey for the site, with `hmac-secret`.
    fn create_passkey(&self) -> Passkey {
        let site = Value::Map(vec![(text("id"), text(SITE))]);
        let user = Value::Map(vec![
            (text("id"), Value::Bytes(b"user-1".to_vec())),
            (text("name"), text("alice")),
        ]);
        let algorithms = Value::Array(vec![Value::Map(vec![
            (text("alg"), int(ML_DSA_65)),
            (text("type"), text("public-key")),
        ])]);
        let extensions = Value::Map(vec![(text("hmac-secret"), Value::Bool(true))]);
        let options = Value::Map(vec![(text("rk"), Value::Bool(true))]);
        let parameters = Value::Map(vec![
            (int(1), Value::Bytes(CLIENT_DATA_HASH.to_vec())),
            (int(2), site),
            (int(3), user),
            (int(4), algorithms),
            (int(6), extensions),
            (int(7), options),
        ]);

        let answer = self.ctap(MAKE_CREDENTIAL, parameters);
        let auth_data = bytes(field(&answer, &int(2)));
        let id_end = 55 + usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
        let (cose_key_start, rest) = auth_data[id_end..].split_at(ML_DSA_65_COSE_KEY_START.len());
        assert_eq!(cose_key_start, ML_DSA_65_COSE_KEY_START);

        Passkey {
            credential_id: auth_data[55..id_end].to_vec(),
            public_key: rest[..ML_DSA_65_PUBLIC_KEY_LENGTH].to_vec(),
        }
    }

    /// Logs in on the site. With a PRF input, it uses `hmac-secret` the way a browser does.
    fn log_in(&self, prf_input: Option<[u8; 32]>) -> Login {
        let mut parameters = vec![
            (int(1), text(SITE)),
            (int(2), Value::Bytes(CLIENT_DATA_HASH.to_vec())),
        ];
        let encryption_key = prf_input.map(|prf_input| {
            let (hmac_secret, encryption_key) = self.hmac_secret(prf_input);
            let extensions = Value::Map(vec![(text("hmac-secret"), hmac_secret)]);
            parameters.push((int(4), extensions));

            encryption_key
        });

        let answer = self.ctap(GET_ASSERTION, Value::Map(parameters));
        let auth_data = bytes(field(&answer, &int(2)));
        let prf_output = encryption_key.map(|encryption_key| {
            let extensions: Value = cbor::decode(&auth_data[37..]).unwrap();
            let sealed_output = bytes(field(&extensions, &text("hmac-secret")));

            v2::decrypt(&encryption_key, sealed_output).unwrap()
        });

        Login {
            credential_id: bytes(field(field(&answer, &int(1)), &text("id"))).to_vec(),
            auth_data: auth_data.to_vec(),
            signature: bytes(field(&answer, &int(3))).to_vec(),
            prf_output,
        }
    }

    /// Agrees on keys with the security key, and gives the `hmac-secret` input of a login for one
    /// PRF input, with the key that opens the PRF output.
    fn hmac_secret(&self, prf_input: [u8; 32]) -> (Value, [u8; 32]) {
        let get_key_agreement = Value::Map(vec![
            (int(1), int(PIN_UV_PROTOCOL)),
            (int(2), int(GET_KEY_AGREEMENT)),
        ]);
        let agreement = self.ctap(CLIENT_PIN, get_key_agreement);
        let server_point = field(&agreement, &int(1));
        let server_public_key = [
            &[0x04],
            bytes(field(server_point, &int(-2))),
            bytes(field(server_point, &int(-3))),
        ]
        .concat();

        let own_key = KeyPair::generate().unwrap();
        let shared = own_key.shared_secret(&server_public_key).unwrap();
        let encryption_key = v2::derive_encryption_key(&shared);
        let salt = v2::encrypt(&encryption_key, &prf_input).unwrap();
        let salt_proof = v2::authenticate(&v2::derive_hmac_key(&shared), &salt).to_vec();

        let (x, y) = own_key.public_key_cose();
        let own_point = Value::Map(vec![
            (int(1), int(2)),
            (int(3), int(-25)),
            (int(-1), int(1)),
            (int(-2), Value::Bytes(x.to_vec())),
            (int(-3), Value::Bytes(y.to_vec())),
        ]);
        let hmac_secret = Value::Map(vec![
            (int(1), own_point),
            (int(2), Value::Bytes(salt)),
            (int(3), Value::Bytes(salt_proof)),
            (int(4), int(PIN_UV_PROTOCOL)),
        ]);

        (hmac_secret, *encryption_key)
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let process_group = format!("-{}", self.wrangler.id());

        let _ = Command::new("kill")
            .args(["-TERM", "--", &process_group])
            .status();
        let _ = self.wrangler.wait();
    }
}

#[test]
#[ignore = "needs `wrangler` and `worker-build` on the PATH, and the target `wasm32-unknown-unknown`"]
fn a_worker_makes_its_vault_with_a_first_pairing_url_and_keeps_a_passkey_and_a_note() {
    let state = tempfile::tempdir().unwrap();
    let init_token = (INIT_TOKEN_SECRET, INIT_TOKEN);

    let mut worker = Worker::start(state.path(), &[init_token]);
    assert_eq!(worker.send("GET", "/v1/status", "no-token", None).0, 401);
    assert_eq!(worker.send("POST", "/v1/init", "no-token", None).0, 401);
    let (status, made) = worker.send("POST", "/v1/init", INIT_TOKEN, None);
    let made: Json = serde_json::from_slice(&made).unwrap();
    assert_eq!(status, 201);
    assert_eq!(worker.send("POST", "/v1/init", INIT_TOKEN, None).0, 409);
    let server_key = made["server_key"].as_str().unwrap();
    assert!(
        made["recovery_key"]
            .as_str()
            .unwrap()
            .starts_with("AGE-SECRET-KEY-PQ-1")
    );
    let pairing_url = made["pairing_url"].as_str().unwrap();
    let (address, code) = pairing_url.split_once("/#").unwrap();
    assert_eq!(address, worker.address);
    worker.full_token = worker.pair(code, "full");
    assert_eq!(
        worker.json("GET", "/v1/status", None),
        (200, json!({"locked": true})),
        "a client pairs with a locked server"
    );
    let full_token = worker.full_token.clone();
    drop(worker);

    let secrets = [init_token, (SERVER_KEY_SECRET, server_key)];
    let mut worker = Worker::start(state.path(), &secrets);
    worker.full_token = full_token.clone();
    assert_eq!(
        worker.json("GET", "/v1/status", None),
        (200, json!({"locked": false}))
    );
    let new_client = json!({"name": "bridge", "access": "sign"});
    let (status, bridge) = worker.json("POST", "/v1/clients", Some(new_client));
    assert_eq!(status, 201);
    worker.sign_token = worker.pair(bridge["code"].as_str().unwrap(), "sign");
    let passkey = worker.create_passkey();
    let login = worker.log_in(Some(PRF_INPUT));
    let login_with_no_prf = worker.log_in(None);
    assert_eq!(login.credential_id, passkey.credential_id);
    assert!(passkey.signed(&login));
    assert!(passkey.signed(&login_with_no_prf));
    assert_eq!(login.prf_output.as_ref().map(Vec::len), Some(32));
    let note = json!({"kind": "note", "text": "a note"});
    let body = json!({"site": SITE, "name": "alice", "secret": note});
    let (status, made) = worker.json("POST", "/v1/entries", Some(body));
    assert_eq!(status, 201);
    let sign_token = worker.sign_token.clone();
    drop(worker);

    let mut worker = Worker::start(state.path(), &secrets);
    worker.full_token = full_token;
    worker.sign_token = sign_token;
    let login_after_restart = worker.log_in(Some(PRF_INPUT));
    assert!(passkey.signed(&login_after_restart));
    assert_eq!(login_after_restart.prf_output, login.prf_output);
    let path = format!("/v1/entries/{SITE}/{}", made["id"].as_str().unwrap());
    let (status, entry) = worker.json("GET", &path, None);
    assert_eq!((status, &entry["secret"]), (200, &note));
    let (status, entries) = worker.json("GET", "/v1/entries", None);
    assert_eq!((status, entries.as_array().map(Vec::len)), (200, Some(2)));
}
