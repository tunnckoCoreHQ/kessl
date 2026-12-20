//! The whole chain but the kernel and the browser: the real `kessl server`, and the loop of
//! the bridge on a device in memory, with the CTAPHID packets that Chromium 159.0.8154.107 sends.
#![cfg(target_os = "linux")]

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::LazyLock;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread::{self, sleep};
use std::time::{Duration, Instant};
use std::{env, iter};

use aws_lc_rs::{digest, signature as independent};
use kessl_core::client::Address;
use kessl_core::vault::ClientAccess;
use kessl_fido::bridge::{Device, Error, Result};
use soft_fido2_crypto::ecdh::KeyPair;
use soft_fido2_crypto::pin_protocol::v2;
use soft_fido2_ctap::cbor::{self, Value};

const KESSL: &str = env!("CARGO_BIN_EXE_kessl");

const CTAPHID_INIT: u8 = 0x06;
const CTAPHID_CBOR: u8 = 0x10;
const CTAPHID_CANCEL: u8 = 0x11;
const CTAPHID_KEEPALIVE: u8 = 0x3b;
const BROADCAST_CHANNEL: [u8; 4] = [0xff; 4];
const CAPABILITY_CBOR: u8 = 0x04;
const PROCESSING: u8 = 0x01;
const USER_PRESENCE_NEEDED: u8 = 0x02;

const MAKE_CREDENTIAL: u8 = 0x01;
const GET_ASSERTION: u8 = 0x02;
const GET_INFO: u8 = 0x04;
const CLIENT_PIN: u8 = 0x06;
const GET_KEY_AGREEMENT: i128 = 0x02;

const CTAP_SUCCESS: u8 = 0x00;
const KEEPALIVE_CANCEL: u8 = 0x2d;
const ML_DSA_65: i128 = -49;

const SITE: &str = "example.com";
const CLIENT_DATA_HASH: [u8; 32] = [0x11; 32];
const PRF_INPUT: &[u8] = b"the PRF input of the website";

/// The same timeout as the command `kessl bridge`.
const SERVER_TIMEOUT: Duration = Duration::from_secs(120);
const WAIT: Duration = Duration::from_secs(20);

fn int(value: i128) -> Value {
    Value::Integer(value)
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn bytes(value: &[u8]) -> Value {
    Value::Bytes(value.to_vec())
}

fn map<const N: usize>(fields: [(Value, Value); N]) -> Value {
    Value::Map(fields.into())
}

fn field<'a>(map: &'a Value, key: &Value) -> Option<&'a Value> {
    let Value::Map(fields) = map else {
        panic!("not a map: {map:?}");
    };

    fields
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn bytes_of(value: &Value) -> &[u8] {
    let Value::Bytes(bytes) = value else {
        panic!("not a byte string: {value:?}");
    };

    bytes
}

/// One CTAP request: the command byte, then the CBOR parameters.
fn request_of(command: u8, parameters: Option<Value>) -> Vec<u8> {
    let mut request = vec![command];
    if let Some(parameters) = parameters {
        request.extend(cbor::encode(&parameters).unwrap());
    }

    request
}

/// The CBOR data of a CTAP response that reports success.
fn data_of(response: &[u8]) -> Value {
    assert_eq!(response[0], CTAP_SUCCESS, "the CTAP status");

    cbor::decode(&response[1..]).unwrap()
}

/// A running server that stops when the test ends.
struct Running {
    process: Child,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// A folder with a `systemd-creds` that seals nothing, so a test needs no TPM, and with a
/// `pinentry` that shows no prompt, so a test shows none on the screen of this machine. The tests
/// run at the same time, so they write the scripts once and share them.
static NO_KEY_PROTECTION: LazyLock<PathBuf> = LazyLock::new(|| {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join("chain-no-key-protection");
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

/// One command of `kessl server` on the vault in this folder, with no key protection, and with the
/// PIN in the variable, so `init` makes the vault and `run` starts unlocked.
fn command(name: &str, folder: &Path) -> Command {
    let path = env::var_os("PATH").unwrap();
    let folders = iter::once(NO_KEY_PROTECTION.clone()).chain(env::split_paths(&path));

    let mut command = Command::new(KESSL);
    command
        .arg("server")
        .arg(name)
        .arg("--dir")
        .arg(folder.join("config"))
        .arg("--store")
        .arg(format!("file://{}", folder.join("data").display()))
        .env("XDG_RUNTIME_DIR", folder.join("runtime"))
        .env("PATH", env::join_paths(folders).unwrap())
        .env("KESSL_PIN", "1234");

    command
}

/// The socket of the vault in this folder.
fn socket_of(folder: &Path) -> PathBuf {
    folder.join("runtime/kessl/default.sock")
}

/// Makes the vault in this folder.
fn init(folder: &Path) {
    let init = command("init", folder).output().unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
}

/// Pairs the bridge with the running server of the vault in this folder over its socket, with the
/// access `sign` and no pairing code, as `kessl bridge` does on its first start. It gives the
/// client token of the bridge.
fn pair_the_bridge(folder: &Path) -> String {
    let address = Address::Socket(socket_of(folder));

    kessl_core::client::pair_here(&address, "kessl-bridge", ClientAccess::Sign, SERVER_TIMEOUT)
        .unwrap()
        .token
}

/// Starts the server of the vault in this folder, and waits until it listens on its socket.
fn run(folder: &Path) -> Running {
    let process = command("run", folder).spawn().unwrap();
    let running = Running { process };

    let deadline = Instant::now() + WAIT;
    while UnixStream::connect(socket_of(folder)).is_err() {
        assert!(Instant::now() < deadline, "the server does not listen");
        sleep(Duration::from_millis(50));
    }

    running
}

/// The device as the bridge holds it. The other side is a [`Chromium`].
struct DeviceInMemory {
    from_browser: Receiver<[u8; 64]>,
    to_browser: Sender<[u8; 64]>,
}

impl Device for DeviceInMemory {
    fn read(&mut self) -> Result<Option<[u8; 64]>> {
        match self.from_browser.try_recv() {
            Ok(packet) => Ok(Some(packet)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(Error::Other("the test is over".to_string())),
        }
    }

    fn write(&mut self, packet: &[u8; 64]) -> Result<()> {
        self.to_browser
            .send(*packet)
            .map_err(|_| Error::Other("the test is over".to_string()))
    }
}

/// One CTAPHID message as the packets that Chromium writes: 64 bytes each, with zeros after the
/// data. The test builds them itself, so it shares no framing code with the bridge.
fn packets_of(channel: [u8; 4], command: u8, data: &[u8]) -> Vec<[u8; 64]> {
    let (head, rest) = data.split_at(data.len().min(57));

    let mut first = [0u8; 64];
    first[..4].copy_from_slice(&channel);
    first[4] = 0x80 | command;
    first[5..7].copy_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
    first[7..7 + head.len()].copy_from_slice(head);

    let mut packets = vec![first];
    for (sequence, chunk) in rest.chunks(59).enumerate() {
        let mut packet = [0u8; 64];
        packet[..4].copy_from_slice(&channel);
        packet[4] = u8::try_from(sequence).unwrap();
        packet[5..5 + chunk.len()].copy_from_slice(chunk);
        packets.push(packet);
    }

    packets
}

/// The key agreement of Chromium with the security key, on PIN/UV protocol 2.
struct KeyAgreement {
    own_key: KeyPair,
    encryption_key: [u8; 32],
    hmac_key: [u8; 32],
}

impl KeyAgreement {
    fn own_point(&self) -> Value {
        let (x, y) = self.own_key.public_key_cose();

        map([
            (int(1), int(2)),
            (int(3), int(-25)),
            (int(-1), int(1)),
            (int(-2), bytes(&x)),
            (int(-3), bytes(&y)),
        ])
    }

    /// The parameters of a login with one PRF input, as Chromium encodes them. Chromium hashes
    /// the PRF input of the website into the input of `hmac-secret`.
    fn get_assertion(&self, prf_input: &[u8]) -> Value {
        let salt = digest::digest(&digest::SHA256, &[b"WebAuthn PRF\0", prf_input].concat());
        let salt_enc = v2::encrypt(&self.encryption_key, salt.as_ref()).unwrap();
        let salt_auth = v2::authenticate(&self.hmac_key, &salt_enc);
        let hmac_secret = map([
            (int(1), self.own_point()),
            (int(2), bytes(&salt_enc)),
            (int(3), bytes(&salt_auth)),
            (int(4), int(2)),
        ]);

        map([
            (int(1), text(SITE)),
            (int(2), bytes(&CLIENT_DATA_HASH)),
            (int(4), map([(text("hmac-secret"), hmac_secret)])),
            (int(5), map([(text("uv"), Value::Bool(true))])),
            (int(7), int(2)),
        ])
    }

    /// The PRF output of a login.
    fn output_of(&self, login: &Login) -> Vec<u8> {
        let extensions = cbor::decode(&login.auth_data[37..]).unwrap();
        let sealed = bytes_of(field(&extensions, &text("hmac-secret")).unwrap());

        v2::decrypt(&self.encryption_key, sealed).unwrap()
    }
}

/// A `makeCredential` request as Chromium encodes it, for a website that asks for a discoverable
/// ML-DSA-65 passkey with the PRF extension.
fn make_credential() -> Value {
    let algorithm = map([
        (text("alg"), int(ML_DSA_65)),
        (text("type"), text("public-key")),
    ]);
    let site = map([(text("id"), text(SITE)), (text("name"), text("Example"))]);
    let user = map([
        (text("id"), bytes(b"the user id")),
        (text("name"), text("alice")),
        (text("displayName"), text("Alice")),
    ]);
    let extensions = map([
        (text("credProtect"), int(2)),
        (text("hmac-secret"), Value::Bool(true)),
    ]);
    let options = map([
        (text("rk"), Value::Bool(true)),
        (text("uv"), Value::Bool(true)),
    ]);

    map([
        (int(1), bytes(&CLIENT_DATA_HASH)),
        (int(2), site),
        (int(3), user),
        (int(4), Value::Array(vec![algorithm])),
        (int(6), extensions),
        (int(7), options),
    ])
}

/// A new ML-DSA-65 passkey as the website sees it.
struct NewPasskey {
    id: Vec<u8>,
    public_key: Vec<u8>,
    auth_data: Vec<u8>,
    extensions: Value,
    signature: Vec<u8>,
}

impl NewPasskey {
    fn read(response: &[u8]) -> Self {
        let data = data_of(response);
        let auth_data = bytes_of(field(&data, &int(2)).unwrap());
        let statement = field(&data, &int(3)).unwrap();
        assert_eq!(field(statement, &text("alg")), Some(&int(ML_DSA_65)));

        // The bytes around the public key are the ones that Chromium reads.
        let id_end = 55 + usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
        let cose_key = &auth_data[id_end..];
        let before = [0xa3, 0x01, 0x07, 0x03, 0x38, 0x30, 0x20, 0x59, 0x07, 0xa0];
        assert_eq!(cose_key[..10], before);

        Self {
            id: auth_data[55..id_end].to_vec(),
            public_key: cose_key[10..1962].to_vec(),
            auth_data: auth_data.to_vec(),
            extensions: cbor::decode(&cose_key[1962..]).unwrap(),
            signature: bytes_of(field(statement, &text("sig")).unwrap()).to_vec(),
        }
    }

    /// Checks a signature of this passkey with AWS-LC, which shares no code with
    /// `soft-fido2-ctap`.
    fn signed(&self, auth_data: &[u8], signature: &[u8]) -> bool {
        let message = [auth_data, &CLIENT_DATA_HASH].concat();

        independent::UnparsedPublicKey::new(&independent::ML_DSA_65, &self.public_key)
            .verify(&message, signature)
            .is_ok()
    }
}

/// A login as the website sees it.
struct Login {
    id: Vec<u8>,
    auth_data: Vec<u8>,
    signature: Vec<u8>,
}

impl Login {
    fn read(response: &[u8]) -> Self {
        let data = data_of(response);
        let credential = field(&data, &int(1)).unwrap();

        Self {
            id: bytes_of(field(credential, &text("id")).unwrap()).to_vec(),
            auth_data: bytes_of(field(&data, &int(2)).unwrap()).to_vec(),
            signature: bytes_of(field(&data, &int(3)).unwrap()).to_vec(),
        }
    }
}

/// Chromium on the other side of the device: it writes packets, and it reads the packets of the
/// bridge.
struct Chromium {
    to_bridge: Sender<[u8; 64]>,
    from_bridge: Receiver<[u8; 64]>,
}

impl Chromium {
    /// Starts the bridge on a device in memory against the server on this socket.
    fn on_a_bridge(socket: PathBuf, client_token: &str) -> Self {
        let (to_bridge, from_browser) = mpsc::channel();
        let (to_browser, from_bridge) = mpsc::channel();
        let device = DeviceInMemory {
            from_browser,
            to_browser,
        };
        let server =
            kessl_fido::bridge::Server::new(&Address::Socket(socket), client_token, SERVER_TIMEOUT);
        thread::spawn(move || kessl_fido::bridge::run(device, server));

        Self {
            to_bridge,
            from_bridge,
        }
    }

    /// Sends one CTAPHID message.
    fn send(&self, channel: [u8; 4], command: u8, data: &[u8]) {
        for packet in packets_of(channel, command, data) {
            self.to_bridge.send(packet).unwrap();
        }
    }

    /// Sends one CTAPHID message, and returns the data of the answer.
    fn exchange(&self, channel: [u8; 4], command: u8, data: &[u8]) -> Vec<u8> {
        self.send(channel, command, data);

        // While the server works for more than 100 milliseconds, the bridge writes keepalive
        // packets with the status "processing" before the answer.
        let processing = packets_of(channel, CTAPHID_KEEPALIVE, &[PROCESSING])[0];
        let mut first = self.receive_packet();
        while first == processing {
            first = self.receive_packet();
        }
        assert_eq!(first[..4], channel, "the channel of the answer");
        assert_eq!(
            first[4],
            0x80 | command,
            "the CTAPHID command of the answer"
        );
        let length = usize::from(u16::from_be_bytes([first[5], first[6]]));

        let mut answer = first[7..].to_vec();
        let mut sequence = 0;
        while answer.len() < length {
            let next = self.receive_packet();
            assert_eq!(next[..4], channel, "the channel of the answer");
            assert_eq!(next[4], sequence, "the order of the packets");

            answer.extend_from_slice(&next[5..]);
            sequence += 1;
        }
        answer.truncate(length);

        answer
    }

    fn receive_packet(&self) -> [u8; 64] {
        self.from_bridge
            .recv_timeout(WAIT)
            .expect("the bridge wrote no packet")
    }

    /// The channel init: Chromium asks for a channel on the broadcast channel, and it sends CTAP
    /// requests only to a device with the `CBOR` capability.
    fn open_channel(&self) -> [u8; 4] {
        let nonce = [0x4b, 0x65, 0x73, 0x73, 0x6c, 0x21, 0x07, 0x08];

        let answer = self.exchange(BROADCAST_CHANNEL, CTAPHID_INIT, &nonce);

        assert_eq!(answer.len(), 17);
        assert_eq!(answer[..8], nonce);
        assert_ne!(answer[16] & CAPABILITY_CBOR, 0, "the CBOR capability");

        answer[8..12].try_into().unwrap()
    }

    /// Sends one CTAP request, and returns the CTAP response.
    fn ctap(&self, channel: [u8; 4], command: u8, parameters: Option<Value>) -> Vec<u8> {
        self.exchange(channel, CTAPHID_CBOR, &request_of(command, parameters))
    }

    fn agree_on_keys(&self, channel: [u8; 4]) -> KeyAgreement {
        let parameters = map([(int(1), int(2)), (int(2), int(GET_KEY_AGREEMENT))]);
        let data = data_of(&self.ctap(channel, CLIENT_PIN, Some(parameters)));
        let point = field(&data, &int(1)).unwrap();

        let x = bytes_of(field(point, &int(-2)).unwrap());
        let y = bytes_of(field(point, &int(-3)).unwrap());
        let own_key = KeyPair::generate().unwrap();
        let shared = own_key.shared_secret(&[&[0x04], x, y].concat()).unwrap();

        KeyAgreement {
            own_key,
            encryption_key: *v2::derive_encryption_key(&shared),
            hmac_key: *v2::derive_hmac_key(&shared),
        }
    }

    /// A login with the PRF input, the way Chromium does it: a key agreement, then the login.
    /// Returns the login and its PRF output.
    fn log_in(&self, channel: [u8; 4]) -> (Login, Vec<u8>) {
        let agreement = self.agree_on_keys(channel);
        let parameters = agreement.get_assertion(PRF_INPUT);
        let login = Login::read(&self.ctap(channel, GET_ASSERTION, Some(parameters)));
        let prf_output = agreement.output_of(&login);

        (login, prf_output)
    }
}

#[test]
fn a_passkey_made_through_the_bridge_logs_in_with_the_same_prf_output_after_a_restart() {
    let folder = tempfile::tempdir().unwrap();
    init(folder.path());
    let server = run(folder.path());
    let chromium = Chromium::on_a_bridge(socket_of(folder.path()), &pair_the_bridge(folder.path()));

    let channel = chromium.open_channel();
    let info = data_of(&chromium.ctap(channel, GET_INFO, None));
    let Some(Value::Array(extensions)) = field(&info, &int(2)) else {
        panic!("getInfo lists no extension: {info:?}");
    };
    assert!(extensions.contains(&text("hmac-secret")), "{extensions:?}");

    let response = chromium.ctap(channel, MAKE_CREDENTIAL, Some(make_credential()));
    let passkey = NewPasskey::read(&response);
    assert!(passkey.signed(&passkey.auth_data, &passkey.signature));
    assert_eq!(
        field(&passkey.extensions, &text("hmac-secret")),
        Some(&Value::Bool(true))
    );

    let (login, prf_output) = chromium.log_in(channel);
    assert_eq!(login.id, passkey.id);
    assert!(passkey.signed(&login.auth_data, &login.signature));
    assert_eq!(prf_output.len(), 32);

    drop(server);
    let _restarted = run(folder.path());
    let (again, prf_output_again) = chromium.log_in(channel);
    assert_eq!(again.id, passkey.id);
    assert!(passkey.signed(&again.auth_data, &again.signature));
    assert_eq!(prf_output_again, prf_output);
}

#[test]
fn a_login_for_a_site_with_no_passkey_gets_keepalive_packets_until_chromium_cancels() {
    let folder = tempfile::tempdir().unwrap();
    init(folder.path());
    let _server = run(folder.path());
    let chromium = Chromium::on_a_bridge(socket_of(folder.path()), &pair_the_bridge(folder.path()));

    let channel = chromium.open_channel();
    let login = map([
        (int(1), text(SITE)),
        (int(2), bytes(&CLIENT_DATA_HASH)),
        (int(5), map([(text("uv"), Value::Bool(true))])),
    ]);
    let processing = packets_of(channel, CTAPHID_KEEPALIVE, &[PROCESSING])[0];
    let keepalive = packets_of(channel, CTAPHID_KEEPALIVE, &[USER_PRESENCE_NEEDED])[0];
    let canceled = packets_of(channel, CTAPHID_CBOR, &[KEEPALIVE_CANCEL])[0];

    chromium.send(
        channel,
        CTAPHID_CBOR,
        &request_of(GET_ASSERTION, Some(login)),
    );
    // The keepalive packets of the time that the server works come first.
    let waiting: Vec<[u8; 64]> = iter::repeat_with(|| chromium.receive_packet())
        .filter(|packet| *packet != processing)
        .take(3)
        .collect();
    chromium.send(channel, CTAPHID_CANCEL, &[]);
    let answer = iter::repeat_with(|| chromium.receive_packet())
        .find(|packet| *packet != keepalive)
        .unwrap();

    assert_eq!(waiting, [keepalive; 3]);
    assert_eq!(answer, canceled);
    data_of(&chromium.ctap(channel, GET_INFO, None));
}
