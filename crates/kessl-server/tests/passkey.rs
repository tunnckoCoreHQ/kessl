//! The passkey logic at the CTAP level, with requests shaped as Chromium 159 sends them.

use aws_lc_rs::{hmac, signature as independent};
use kessl_server::SecurityKey;
use kessl_vault::{Entry, Secret, Vault};
use soft_fido2_crypto::ecdh::KeyPair;
use soft_fido2_crypto::pin_protocol::v2;
use soft_fido2_ctap::Credential;
use soft_fido2_ctap::cbor::{self, Value};
use tokio::runtime::Runtime;

const MAKE_CREDENTIAL: u8 = 0x01;
const GET_ASSERTION: u8 = 0x02;
const GET_INFO: u8 = 0x04;
const CLIENT_PIN: u8 = 0x06;
const RESET: u8 = 0x07;
const GET_NEXT_ASSERTION: u8 = 0x08;
const CREDENTIAL_MANAGEMENT: u8 = 0x0a;

const GET_PIN_RETRIES: i128 = 0x01;
const GET_KEY_AGREEMENT: i128 = 0x02;
const SET_PIN: i128 = 0x03;

const CTAP_SUCCESS: u8 = 0x00;
const CREDENTIAL_EXCLUDED: u8 = 0x19;
const OPERATION_DENIED: u8 = 0x27;
const NO_CREDENTIALS: u8 = 0x2e;
const NOT_ALLOWED: u8 = 0x30;

const ML_DSA_65: i128 = -49;
const ML_DSA_44: i128 = -48;
const EDDSA: i128 = -8;
const ES256: i128 = -7;

const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
const BACKUP_ELIGIBLE: u8 = 0x08;
const ATTESTED_CREDENTIAL_DATA: u8 = 0x40;
const EXTENSION_DATA: u8 = 0x80;

/// The largest CTAPHID message: one packet with 57 bytes of it, then 128 packets with 59 bytes.
const CTAPHID_MESSAGE: usize = 57 + 128 * 59;

const SITE: &str = "example.com";
const CLIENT_DATA_HASH: [u8; 32] = [0x11; 32];
/// The time of a request, in seconds since the Unix epoch, when a test sets no other.
const NOW: u64 = 1_766_188_800;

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

/// Chromium refuses a map whose keys are not in the canonical order of CTAP.
fn assert_canonical(value: &Value) {
    match value {
        Value::Map(fields) => {
            let keys: Vec<Vec<u8>> = fields
                .iter()
                .map(|(key, _)| cbor::encode(key).unwrap())
                .collect();
            assert!(
                keys.windows(2).all(|pair| pair[0] < pair[1]),
                "the keys of a map are out of order: {value:?}"
            );

            for (_, value) in fields {
                assert_canonical(value);
            }
        }
        Value::Array(items) => items.iter().for_each(assert_canonical),
        _ => {}
    }
}

fn decode(data: &[u8]) -> Value {
    let value = cbor::decode(data).unwrap();
    assert_canonical(&value);

    value
}

/// The CBOR data of a CTAP response that reports success.
fn data_of(response: &[u8]) -> Value {
    assert_eq!(response[0], CTAP_SUCCESS, "the CTAP status");

    decode(&response[1..])
}

/// One CTAP request: the command byte, then the CBOR parameters.
fn request(command: u8, parameters: Option<Value>) -> Vec<u8> {
    let mut request = vec![command];
    if let Some(parameters) = parameters {
        request.extend(cbor::encode(&parameters).unwrap());
    }

    request
}

/// Sets one parameter of a request, and keeps the keys in their canonical order.
fn with(parameters: Value, key: i128, parameter: Value) -> Value {
    let Value::Map(mut parameters) = parameters else {
        panic!("not a map: {parameters:?}");
    };
    parameters.retain(|(name, _)| name != &int(key));
    parameters.push((int(key), parameter));
    parameters.sort_by_key(|(key, _)| cbor::encode(key).unwrap());

    Value::Map(parameters)
}

/// A `makeCredential` request as Chromium encodes it, for a website that asks for a discoverable
/// passkey with the PRF extension.
fn make_credential(user_id: &[u8], algorithms: &[i128]) -> Value {
    let algorithms = algorithms
        .iter()
        .map(|algorithm| {
            map([
                (text("alg"), int(*algorithm)),
                (text("type"), text("public-key")),
            ])
        })
        .collect();
    let site = map([(text("id"), text(SITE)), (text("name"), text("Example"))]);
    let user = map([
        (text("id"), bytes(user_id)),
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
        (int(4), Value::Array(algorithms)),
        (int(6), extensions),
        (int(7), options),
    ])
}

/// A `getAssertion` request as Chromium encodes it, for a login without a list of passkeys.
fn get_assertion() -> Value {
    map([
        (int(1), text(SITE)),
        (int(2), bytes(&CLIENT_DATA_HASH)),
        (int(5), map([(text("uv"), Value::Bool(true))])),
    ])
}

/// A list of passkeys as Chromium encodes it: the allow list, or the exclude list.
fn list_of(ids: &[&[u8]]) -> Value {
    let descriptors = ids
        .iter()
        .map(|id| map([(text("id"), bytes(id)), (text("type"), text("public-key"))]))
        .collect();

    Value::Array(descriptors)
}

/// The request that Chromium sends to make a security key wait for a touch: `GetTouchRequest` in
/// `device/fido/make_credential_task.cc`.
fn touch_request() -> Value {
    let hash_of_no_client_data = [
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9,
        0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52,
        0xb8, 0x55,
    ];
    let algorithm = map([
        (text("alg"), int(ES256)),
        (text("type"), text("public-key")),
    ]);

    map([
        (int(1), bytes(&hash_of_no_client_data)),
        (int(2), map([(text("id"), text(".dummy"))])),
        (
            int(3),
            map([(text("id"), bytes(&[1])), (text("name"), text("dummy"))]),
        ),
        (int(4), Value::Array(vec![algorithm])),
    ])
}

/// The public key of a COSE key in the form that the independent verifier takes, and the length
/// of the COSE key. The bytes around the public key are the ones that Chromium reads.
fn public_key_of(cose_key: &[u8], algorithm: i128) -> (Vec<u8>, usize) {
    match algorithm {
        ML_DSA_65 => {
            let before = [0xa3, 0x01, 0x07, 0x03, 0x38, 0x30, 0x20, 0x59, 0x07, 0xa0];
            assert_eq!(cose_key[..10], before);

            (cose_key[10..1962].to_vec(), 1962)
        }
        ES256 => {
            let before_x = [0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
            let before_y = [0x22, 0x58, 0x20];
            assert_eq!(cose_key[..10], before_x);
            assert_eq!(cose_key[42..45], before_y);

            let point = [&[0x04], &cose_key[10..42], &cose_key[45..77]].concat();

            (point, 77)
        }
        EDDSA => {
            let before = [0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
            assert_eq!(cose_key[..10], before);

            (cose_key[10..42].to_vec(), 42)
        }
        other => panic!("an algorithm that no test uses: {other}"),
    }
}

/// A new passkey as the website sees it.
struct NewPasskey {
    algorithm: i128,
    id: Vec<u8>,
    public_key: Vec<u8>,
    auth_data: Vec<u8>,
    extensions: Value,
    signature: Vec<u8>,
    response_length: usize,
}

impl NewPasskey {
    fn read(response: &[u8]) -> Self {
        let data = data_of(response);
        assert_eq!(field(&data, &int(1)), Some(&text("packed")));
        let auth_data = bytes_of(field(&data, &int(2)).unwrap());
        let statement = field(&data, &int(3)).unwrap();
        let Some(Value::Integer(algorithm)) = field(statement, &text("alg")) else {
            panic!("the attestation statement names no algorithm");
        };

        let id_end = 55 + usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
        let (public_key, key_length) = public_key_of(&auth_data[id_end..], *algorithm);

        Self {
            algorithm: *algorithm,
            id: auth_data[55..id_end].to_vec(),
            public_key,
            auth_data: auth_data.to_vec(),
            extensions: decode(&auth_data[id_end + key_length..]),
            signature: bytes_of(field(statement, &text("sig")).unwrap()).to_vec(),
            response_length: response.len(),
        }
    }

    /// Checks a signature of this passkey with AWS-LC, which shares no code with
    /// `soft-fido2-ctap`.
    fn signed(&self, auth_data: &[u8], signature: &[u8]) -> bool {
        let algorithm: &dyn independent::VerificationAlgorithm = match self.algorithm {
            ML_DSA_65 => &independent::ML_DSA_65,
            ES256 => &independent::ECDSA_P256_SHA256_ASN1,
            EDDSA => &independent::ED25519,
            other => panic!("an algorithm that no test uses: {other}"),
        };
        let message = [auth_data, &CLIENT_DATA_HASH].concat();

        independent::UnparsedPublicKey::new(algorithm, &self.public_key)
            .verify(&message, signature)
            .is_ok()
    }
}

/// A login as the website sees it.
struct Login {
    id: Vec<u8>,
    auth_data: Vec<u8>,
    signature: Vec<u8>,
    number_of_passkeys: Option<Value>,
    response_length: usize,
}

impl Login {
    fn read(response: &[u8]) -> Self {
        let data = data_of(response);
        let credential = field(&data, &int(1)).unwrap();

        Self {
            id: bytes_of(field(credential, &text("id")).unwrap()).to_vec(),
            auth_data: bytes_of(field(&data, &int(2)).unwrap()).to_vec(),
            signature: bytes_of(field(&data, &int(3)).unwrap()).to_vec(),
            number_of_passkeys: field(&data, &int(5)).cloned(),
            response_length: response.len(),
        }
    }
}

fn flags_of(auth_data: &[u8]) -> u8 {
    auth_data[32]
}

fn counter_of(auth_data: &[u8]) -> u32 {
    u32::from_be_bytes(auth_data[33..37].try_into().unwrap())
}

/// The key agreement of a browser with the security key, on PIN/UV protocol 2.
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

    /// The parameters of a login with one input of `hmac-secret`, as Chromium encodes them.
    fn get_assertion(&self, salt: &[u8; 32]) -> Value {
        let salt_enc = v2::encrypt(&self.encryption_key, salt).unwrap();
        let salt_auth = v2::authenticate(&self.hmac_key, &salt_enc);
        let hmac_secret = map([
            (int(1), self.own_point()),
            (int(2), bytes(&salt_enc)),
            (int(3), bytes(&salt_auth)),
            (int(4), int(2)),
        ]);

        let extensions = map([(text("hmac-secret"), hmac_secret)]);

        with(with(get_assertion(), 4, extensions), 7, int(2))
    }

    /// The output of `hmac-secret` in a login.
    fn output_of(&self, login: &Login) -> Vec<u8> {
        let extensions = decode(&login.auth_data[37..]);
        let sealed = bytes_of(field(&extensions, &text("hmac-secret")).unwrap());

        v2::decrypt(&self.encryption_key, sealed).unwrap()
    }
}

/// The security key on a vault in memory, with the time that each request gets.
struct Server {
    key: SecurityKey,
    vault: Vault,
    /// The time of the next request.
    now: u64,
    runtime: Runtime,
}

impl Server {
    fn new() -> Self {
        let runtime = Runtime::new().unwrap();
        let storage = kessl_vault::storage_from_url("memory:///", []).unwrap();
        let server_key = kessl_vault::KeyPair::generate();
        let recovery_key = kessl_vault::KeyPair::generate();
        let vault = runtime
            .block_on(Vault::create(storage, &server_key, &recovery_key))
            .unwrap();

        Self {
            key: SecurityKey::new(),
            vault,
            now: NOW,
            runtime,
        }
    }

    /// A new process: the vault is the same, and nothing else is.
    fn restart(&mut self) {
        self.key = SecurityKey::new();
    }

    /// The answer to one request, or `None` when the security key stays silent.
    fn answer(&mut self, command: u8, parameters: Option<Value>) -> Option<Vec<u8>> {
        let request = request(command, parameters);
        let answer = self.key.answer(&self.vault, &request, self.now);

        self.runtime.block_on(answer).unwrap().response
    }

    fn ctap(&mut self, command: u8, parameters: Option<Value>) -> Vec<u8> {
        self.answer(command, parameters)
            .expect("the security key stays silent")
    }

    /// The entries of the vault, the one with the lowest id first.
    fn entries(&self) -> Vec<Entry> {
        let mut entries = self.runtime.block_on(self.vault.list_all()).unwrap();
        entries.sort_by(|one, other| one.id.cmp(&other.id));

        entries
    }

    /// The bytes of the credential of the only entry of the vault.
    fn stored_credential(&self) -> Vec<u8> {
        match self.entries().as_slice() {
            [
                Entry {
                    secret: Secret::Passkey { credential },
                    ..
                },
            ] => credential.clone(),
            entries => panic!("the vault holds {} entries, not one passkey", entries.len()),
        }
    }

    fn create_passkey(&mut self, user_id: &[u8], algorithms: &[i128]) -> NewPasskey {
        let parameters = make_credential(user_id, algorithms);

        NewPasskey::read(&self.ctap(MAKE_CREDENTIAL, Some(parameters)))
    }

    fn log_in(&mut self, parameters: Value) -> Login {
        Login::read(&self.ctap(GET_ASSERTION, Some(parameters)))
    }

    fn agree_on_keys(&mut self) -> KeyAgreement {
        let parameters = map([(int(1), int(2)), (int(2), int(GET_KEY_AGREEMENT))]);
        let data = data_of(&self.ctap(CLIENT_PIN, Some(parameters)));
        let point = field(&data, &int(1)).unwrap();
        assert_eq!(field(point, &int(1)), Some(&int(2)));
        assert_eq!(field(point, &int(3)), Some(&int(-25)));
        assert_eq!(field(point, &int(-1)), Some(&int(1)));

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

    /// The PRF output of the passkey of the site for one input, the way Chromium gets it.
    fn prf_output(&mut self, salt: &[u8; 32]) -> Vec<u8> {
        let agreement = self.agree_on_keys();
        let login = self.log_in(agreement.get_assertion(salt));

        agreement.output_of(&login)
    }
}

#[test]
fn get_info_shows_what_a_browser_sees() {
    let mut server = Server::new();

    let info = data_of(&server.ctap(GET_INFO, None));

    let versions = field(&info, &int(1)).unwrap();
    assert_eq!(versions, &Value::Array(vec![text("FIDO_2_0")]));
    assert_eq!(bytes_of(field(&info, &int(3)).unwrap()).len(), 16);

    let options = field(&info, &int(4)).unwrap();
    assert_eq!(field(options, &text("clientPin")), None);
    assert_eq!(
        field(options, &text("pinUvAuthToken")),
        Some(&Value::Bool(false))
    );
    assert_eq!(field(options, &text("uv")), Some(&Value::Bool(true)));
    assert_eq!(field(options, &text("alwaysUv")), Some(&Value::Bool(true)));
    assert_eq!(field(options, &text("up")), Some(&Value::Bool(true)));
    assert_eq!(field(options, &text("rk")), Some(&Value::Bool(true)));
    assert_eq!(field(options, &text("credMgmt")), Some(&Value::Bool(false)));

    let extensions = field(&info, &int(2)).unwrap();
    assert_eq!(
        extensions,
        &Value::Array(vec![text("credProtect"), text("hmac-secret")])
    );
    let protocols = field(&info, &int(6)).unwrap();
    assert_eq!(protocols, &Value::Array(vec![int(2)]));

    let algorithms = [ML_DSA_65, ML_DSA_44, EDDSA, ES256].map(|algorithm| {
        map([
            (text("alg"), int(algorithm)),
            (text("type"), text("public-key")),
        ])
    });
    assert_eq!(
        field(&info, &int(10)).unwrap(),
        &Value::Array(algorithms.into())
    );

    assert!(server.entries().is_empty());
}

#[test]
fn an_ml_dsa_65_passkey_signs_what_an_independent_verifier_accepts() {
    let mut server = Server::new();

    let passkey = server.create_passkey(b"user-1", &[ML_DSA_65, ES256]);
    assert_eq!(passkey.algorithm, ML_DSA_65);
    assert!(passkey.signed(&passkey.auth_data, &passkey.signature));
    assert!(passkey.response_length <= CTAPHID_MESSAGE);

    let login = server.log_in(get_assertion());
    assert_eq!(login.id, passkey.id);
    assert!(passkey.signed(&login.auth_data, &login.signature));
    assert!(!passkey.signed(&login.auth_data, &passkey.signature));
    assert!(login.response_length <= CTAPHID_MESSAGE);
}

#[test]
fn es256_and_eddsa_passkeys_sign_what_an_independent_verifier_accepts() {
    for algorithm in [ES256, EDDSA] {
        let mut server = Server::new();

        let passkey = server.create_passkey(b"user-1", &[algorithm, ML_DSA_65]);
        assert_eq!(passkey.algorithm, algorithm);
        assert!(passkey.signed(&passkey.auth_data, &passkey.signature));

        let login = server.log_in(with(get_assertion(), 3, list_of(&[&passkey.id])));
        assert_eq!(login.id, passkey.id);
        assert!(passkey.signed(&login.auth_data, &login.signature));
        assert!(!passkey.signed(&login.auth_data, &passkey.signature));
    }
}

#[test]
fn a_passkey_gives_the_same_prf_output_after_a_restart() {
    let mut server = Server::new();
    let salt = [0x33; 32];
    let passkey = server.create_passkey(b"user-1", &[ML_DSA_65]);
    assert_eq!(
        field(&passkey.extensions, &text("hmac-secret")),
        Some(&Value::Bool(true))
    );

    let output = server.prf_output(&salt);
    server.restart();
    let output_after_restart = server.prf_output(&salt);

    assert_eq!(output_after_restart, output);
    assert_ne!(server.prf_output(&[0x44; 32]), output);

    let stored: Credential = cbor::decode(&server.stored_credential()).unwrap();
    let key = hmac::Key::new(hmac::HMAC_SHA256, stored.cred_random.unwrap().as_slice());
    assert_eq!(output, hmac::sign(&key, &salt).as_ref());
}

#[test]
fn the_use_counter_of_a_passkey_is_always_zero() {
    let mut server = Server::new();
    let passkey = server.create_passkey(b"user-1", &[ML_DSA_65]);
    let stored = server.stored_credential();

    let first_login = server.log_in(get_assertion());
    let second_login = server.log_in(get_assertion());

    assert_eq!(counter_of(&passkey.auth_data), 0);
    assert_eq!(counter_of(&first_login.auth_data), 0);
    assert_eq!(counter_of(&second_login.auth_data), 0);
    assert_eq!(server.stored_credential(), stored);
}

#[test]
fn a_passkey_is_marked_as_able_to_be_backed_up() {
    let mut server = Server::new();

    let passkey = server.create_passkey(b"user-1", &[ML_DSA_65]);
    let login = server.log_in(get_assertion());

    assert_eq!(
        flags_of(&passkey.auth_data),
        USER_PRESENT | USER_VERIFIED | BACKUP_ELIGIBLE | ATTESTED_CREDENTIAL_DATA | EXTENSION_DATA
    );
    assert_eq!(
        flags_of(&login.auth_data),
        USER_PRESENT | USER_VERIFIED | BACKUP_ELIGIBLE
    );
}

#[test]
fn a_website_that_excludes_its_passkey_gets_no_second_one() {
    let mut server = Server::new();
    let passkey = server.create_passkey(b"user-1", &[ML_DSA_65]);

    let parameters = with(
        make_credential(b"user-1", &[ML_DSA_65]),
        5,
        list_of(&[&passkey.id]),
    );
    let response = server.ctap(MAKE_CREDENTIAL, Some(parameters));

    assert_eq!(response, [CREDENTIAL_EXCLUDED]);
    assert_eq!(server.entries().len(), 1);
}

#[test]
fn two_passkeys_of_one_site_come_one_after_the_other() {
    let mut server = Server::new();
    let passkeys = [
        server.create_passkey(b"user-1", &[ML_DSA_65]),
        server.create_passkey(b"user-2", &[ML_DSA_65]),
    ];

    let first = server.log_in(get_assertion());
    let second = Login::read(&server.ctap(GET_NEXT_ASSERTION, None));

    assert_eq!(first.number_of_passkeys, Some(int(2)));
    assert_ne!(first.id, second.id);
    for login in [first, second] {
        let passkey = passkeys.iter().find(|passkey| passkey.id == login.id);
        assert!(passkey.is_some_and(|passkey| passkey.signed(&login.auth_data, &login.signature)));
    }
}

#[test]
fn a_login_answers_with_the_newest_passkey_by_the_time_of_each_request() {
    let mut server = Server::new();
    let mut made = Vec::new();
    for (user_id, now) in [(b"user-1", 2_000), (b"user-2", 3_000), (b"user-3", 1_000)] {
        server.now = now;
        made.push(server.create_passkey(user_id, &[ES256]).id);
    }

    server.now = 4_000;
    let login = server.log_in(get_assertion());

    assert_eq!(login.id, made[1]);
}

#[test]
fn the_next_passkey_of_a_login_is_refused_30_seconds_after_the_request_before_it() {
    let mut server = Server::new();
    server.create_passkey(b"user-1", &[ES256]);
    server.create_passkey(b"user-2", &[ES256]);

    server.log_in(get_assertion());
    server.now += 31;
    let response = server.ctap(GET_NEXT_ASSERTION, None);

    assert_eq!(response, [NOT_ALLOWED]);
}

#[test]
fn the_reset_command_is_refused() {
    let mut server = Server::new();
    let passkey = server.create_passkey(b"user-1", &[ML_DSA_65]);
    let agreement = server.agree_on_keys();

    let response = server.ctap(RESET, None);

    assert_eq!(response, [OPERATION_DENIED]);
    let login = server.log_in(agreement.get_assertion(&[0x33; 32]));
    assert_eq!(login.id, passkey.id);
    assert_eq!(agreement.output_of(&login).len(), 32);
}

#[test]
fn no_request_takes_a_security_key_pin_path() {
    let mut server = Server::new();
    let agreement = server.agree_on_keys();

    let mut pin = [0; 64];
    pin[..4].copy_from_slice(b"1234");
    let new_pin_enc = v2::encrypt(&agreement.encryption_key, &pin).unwrap();
    let pin_auth = v2::authenticate(&agreement.hmac_key, &new_pin_enc);
    let set_pin = map([
        (int(1), int(2)),
        (int(2), int(SET_PIN)),
        (int(3), agreement.own_point()),
        (int(4), bytes(&pin_auth)),
        (int(5), bytes(&new_pin_enc)),
    ]);
    let get_pin_retries = map([(int(1), int(2)), (int(2), int(GET_PIN_RETRIES))]);

    assert_eq!(server.ctap(CLIENT_PIN, Some(set_pin)), [OPERATION_DENIED]);
    assert_eq!(
        server.ctap(CLIENT_PIN, Some(get_pin_retries)),
        [OPERATION_DENIED]
    );
}

#[test]
fn credential_management_is_not_offered() {
    let mut server = Server::new();
    let get_metadata = map([(int(1), int(1))]);

    let response = server.ctap(CREDENTIAL_MANAGEMENT, Some(get_metadata));

    assert_eq!(response, [OPERATION_DENIED]);
}

#[test]
fn an_empty_request_is_refused() {
    let mut server = Server::new();

    let answer = server.key.answer(&server.vault, &[], NOW);
    let response = server.runtime.block_on(answer).unwrap().response;

    assert_eq!(response, Some(vec![OPERATION_DENIED]));
}

#[test]
fn a_second_passkey_for_the_same_user_replaces_the_first() {
    let mut server = Server::new();
    server.create_passkey(b"user-1", &[ML_DSA_65]);
    let of_another_user = server.create_passkey(b"user-2", &[ML_DSA_65]);

    let second = server.create_passkey(b"user-1", &[ML_DSA_65]);

    let stored: Vec<String> = server.entries().into_iter().map(|entry| entry.id).collect();
    let mut kept = [hex::encode(&of_another_user.id), hex::encode(&second.id)];
    kept.sort();
    assert_eq!(stored, kept);
}

#[test]
fn a_touch_request_of_chromium_gets_no_answer_and_stores_nothing() {
    let mut server = Server::new();

    let answer = server.answer(MAKE_CREDENTIAL, Some(touch_request()));

    assert_eq!(answer, None);
    assert!(server.entries().is_empty());
}

#[test]
fn every_passkey_is_stored_and_discoverable() {
    let mut server = Server::new();
    let not_discoverable = map([(text("uv"), Value::Bool(true))]);
    let parameters = with(
        make_credential(b"user-1", &[ML_DSA_65]),
        7,
        not_discoverable,
    );

    let passkey = NewPasskey::read(&server.ctap(MAKE_CREDENTIAL, Some(parameters)));

    let entries = server.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].id, hex::encode(&passkey.id));
    assert_eq!(entries[0].site, SITE);
    assert_eq!(entries[0].name, "alice");
    assert_eq!(server.log_in(get_assertion()).id, passkey.id);
}

#[test]
fn a_passkey_signs_nothing_for_another_site() {
    let mut server = Server::new();
    let passkey = server.create_passkey(b"user-1", &[ML_DSA_65]);
    let secret = Secret::Passkey {
        credential: server.stored_credential(),
    };
    let mut under_another_site = Entry::new("example.org", "alice", secret, NOW);
    under_another_site.id = hex::encode(&passkey.id);
    let put = server.vault.put(&under_another_site);
    server.runtime.block_on(put).unwrap();
    let login = with(get_assertion(), 1, text("example.org"));

    let answer = server.answer(GET_ASSERTION, Some(login));

    assert_eq!(answer, None);
}

#[test]
fn a_login_that_asks_for_user_presence_and_finds_no_passkey_gets_no_answer() {
    let mut server = Server::new();
    let of_a_phone = with(get_assertion(), 3, list_of(&[b"a-passkey-of-a-phone"]));
    let presence_named = with(get_assertion(), 5, map([(text("up"), Value::Bool(true))]));

    for login in [get_assertion(), of_a_phone, presence_named] {
        let answer = server.answer(GET_ASSERTION, Some(login));

        assert_eq!(answer, None);
    }
}

#[test]
fn a_probe_that_finds_no_passkey_gets_no_credentials_at_once() {
    let mut server = Server::new();
    let no_presence = map([(text("up"), Value::Bool(false))]);
    let of_a_phone = with(get_assertion(), 3, list_of(&[b"a-passkey-of-a-phone"]));

    let response = server.ctap(GET_ASSERTION, Some(with(of_a_phone, 5, no_presence)));

    assert_eq!(response, [NO_CREDENTIALS]);
}
