//! The passkey logic of the server, on `soft-fido2-ctap`.
//!
//! This module has no vault, no HTTP, and no `async`. A caller reads the site of a CTAP request
//! with [`site_of`], loads the passkeys of that site from the vault, and gives them to
//! [`SecurityKey::answer`] with the request and the current time. It stores what the [`Answer`]
//! names before it sends the CTAP response.

use std::mem;
use std::sync::{Mutex, MutexGuard, PoisonError};

use soft_fido2_ctap::algorithms::{EDDSA, ES256, ML_DSA_44, ML_DSA_65};
use soft_fido2_ctap::authenticator::AuthenticatorOptions;
use soft_fido2_ctap::callbacks::PlatformCallbacks;
use soft_fido2_ctap::cbor::{self, MapParser};
use soft_fido2_ctap::commands::CommandCode;
use soft_fido2_ctap::extensions::ext_ids::{CRED_PROTECT, HMAC_SECRET};
use soft_fido2_ctap::{
    Authenticator, AuthenticatorConfig, CommandDispatcher, Credential, CredentialBackupState,
    CredentialStorageCallbacks, RelyingParty, StatusCode, UpResult, UserInteractionCallbacks,
    UvResult,
};

/// The site of the passkey that Chromium asks a security key to make when it wants a touch and
/// nothing else: `kDummyRpID` in its `device/fido`. No website has this site. Chromium sends this
/// request only to report a failure after the touch, so the security key gives it no answer.
const TOUCH_SITE: &str = ".dummy";

/// The key of `rp`, which holds the site, in the parameters of `makeCredential`.
const MAKE_CREDENTIAL_RP: i32 = 0x02;
/// The key of `rpId`, which is the site, in the parameters of `getAssertion`.
const GET_ASSERTION_RP_ID: i32 = 0x01;
/// The key of the options in the parameters of `getAssertion`.
const GET_ASSERTION_OPTIONS: i32 = 0x05;
/// The key of the subcommand in the parameters of `clientPIN`.
const CLIENT_PIN_SUBCOMMAND: i32 = 0x02;
/// The subcommand of `clientPIN` that gives the key agreement of `hmac-secret`.
const GET_KEY_AGREEMENT: u8 = 0x02;

/// A passkey in the form that the vault stores: the bytes of the `soft-fido2-ctap` credential.
#[derive(Clone)]
pub struct Passkey {
    bytes: Vec<u8>,
    credential: Credential,
}

impl Passkey {
    /// Reads a stored passkey. It gives `None` when the bytes are no credential.
    pub fn from_bytes(bytes: Vec<u8>) -> Option<Self> {
        let credential = cbor::decode(&bytes).ok()?;

        Some(Self { bytes, credential })
    }

    fn new(credential: &Credential) -> Result<Self, StatusCode> {
        let mut bytes = Vec::new();
        cbor::into_writer(credential, &mut bytes)?;

        Ok(Self {
            bytes,
            credential: credential.clone(),
        })
    }

    /// The bytes that the vault stores as the secret of the entry.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The credential id. The id of the entry is its lowercase hex.
    pub fn id(&self) -> &[u8] {
        &self.credential.id
    }

    /// The site of the entry.
    pub fn site(&self) -> &str {
        &self.credential.rp_id
    }

    /// The name of the user that the website gave, for the name of the entry.
    pub fn user_name(&self) -> Option<&str> {
        self.credential.user_name.as_deref()
    }
}

/// What the security key answers to one CTAP request, and what the request changed.
pub struct Answer {
    /// The CTAP response: the status byte, then the CBOR data. It is `None` when the security key
    /// stays silent: a login that asks for user presence found no passkey, or Chromium asks for a
    /// touch.
    pub response: Option<Vec<u8>>,
    /// The passkeys to store before the response goes out.
    pub store: Vec<Passkey>,
    /// The passkeys to delete.
    pub delete: Vec<Passkey>,
    /// Whether the request made a passkey or signed with one.
    pub used_passkey: bool,
}

impl Answer {
    /// The answer to a request that changed nothing and used no passkey.
    fn without_change(response: Option<Vec<u8>>) -> Self {
        Self {
            response,
            store: Vec::new(),
            delete: Vec::new(),
            used_passkey: false,
        }
    }
}

/// The session of a CTAP request: the passkeys of one site, the time of the request, and what the
/// request changed.
#[derive(Default)]
struct Session {
    passkeys: Vec<Passkey>,
    /// The seconds since the Unix epoch.
    now: u64,
    store: Vec<Passkey>,
    delete: Vec<Passkey>,
}

/// What `soft-fido2-ctap` asks while it runs a request: the consent of the owner, and the storage.
#[derive(Default)]
struct Callbacks {
    session: Mutex<Session>,
}

impl Callbacks {
    fn session(&self) -> MutexGuard<'_, Session> {
        self.session.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

// @lat: [[0003-an-unlocked-server-answers-without-asking]]
// An unlocked server answers without asking: user presence and user verification are given.
impl UserInteractionCallbacks for Callbacks {
    fn request_up(&self, _: &str, _: Option<&str>, _: &str) -> Result<UpResult, StatusCode> {
        Ok(UpResult::Accepted)
    }

    fn request_uv(&self, _: &str, _: Option<&str>, _: &str) -> Result<UvResult, StatusCode> {
        Ok(UvResult::Accepted)
    }

    // The browser reads the other passkeys of the site with `getNextAssertion`, and shows its own
    // list of them.
    fn select_credential(&self, _: &str, _: &[String]) -> Result<usize, StatusCode> {
        Ok(0)
    }
}

impl CredentialStorageCallbacks for Callbacks {
    fn write_credential(&self, credential: &Credential) -> Result<(), StatusCode> {
        let mut session = self.session();

        // `soft-fido2-ctap` reads the system clock for the creation time only with its feature
        // `std`, and a login answers with the newest passkey first.
        let credential = &Credential {
            created: session.now as i64,
            ..credential.clone()
        };
        let passkey = Passkey::new(credential)?;

        // A second passkey for the same site and the same user id replaces the first.
        let (replaced, kept): (Vec<_>, Vec<_>) = mem::take(&mut session.passkeys)
            .into_iter()
            .partition(|stored| {
                stored.site() == passkey.site() && stored.credential.user_id == credential.user_id
            });
        session.passkeys = kept;
        session.delete.extend(replaced);

        session.passkeys.push(passkey.clone());
        session.store.push(passkey);

        Ok(())
    }

    fn read_credentials(
        &self,
        rp_id: &str,
        user_id: Option<&[u8]>,
    ) -> Result<Vec<Credential>, StatusCode> {
        let credentials = self
            .session()
            .passkeys
            .iter()
            .map(|passkey| &passkey.credential)
            .filter(|credential| credential.rp_id == rp_id)
            .filter(|credential| user_id.is_none_or(|user_id| credential.user_id == user_id))
            .cloned()
            .collect();

        Ok(credentials)
    }

    fn get_credential(&self, credential_id: &[u8]) -> Result<Credential, StatusCode> {
        self.session()
            .passkeys
            .iter()
            .find(|passkey| passkey.id() == credential_id)
            .map(|passkey| passkey.credential.clone())
            .ok_or(StatusCode::NoCredentials)
    }

    fn credential_exists(&self, credential_id: &[u8]) -> Result<bool, StatusCode> {
        Ok(self.get_credential(credential_id).is_ok())
    }

    fn credential_count(&self) -> Result<usize, StatusCode> {
        Ok(self.session().passkeys.len())
    }

    // The security key offers no credential management and no reset, and a use counter never
    // changes. So no request that it runs reaches the three functions below.
    fn delete_credential(&self, _: &[u8]) -> Result<(), StatusCode> {
        Err(StatusCode::OperationDenied)
    }

    fn update_credential(&self, _: &Credential) -> Result<(), StatusCode> {
        Err(StatusCode::OperationDenied)
    }

    fn enumerate_rps(&self) -> Result<Vec<(String, Option<String>, usize)>, StatusCode> {
        Err(StatusCode::OperationDenied)
    }
}

impl PlatformCallbacks for Callbacks {
    fn get_timestamp_ms(&self) -> u64 {
        self.session().now * 1000
    }
}

/// Reads the site from a CTAP request without running it, so the caller can load the session.
///
/// It gives `None` for a request that names no site, such as `getInfo`.
pub fn site_of(request: &[u8]) -> Option<String> {
    let (command, parameters) = request.split_first()?;
    let parameters = MapParser::from_bytes(parameters).ok()?;

    match CommandCode::from_u8(*command)? {
        CommandCode::MakeCredential => {
            let site: RelyingParty = parameters.get(MAKE_CREDENTIAL_RP).ok()?;

            Some(site.id)
        }
        CommandCode::GetAssertion => parameters.get(GET_ASSERTION_RP_ID).ok(),
        _ => None,
    }
}

/// Whether the security key runs a request.
///
/// It runs what a browser needs to make and use a passkey. It refuses every other request with
/// the CTAP status `OPERATION_DENIED`: the reset command, credential management, and every
/// request for a security key PIN but the key agreement.
fn runs(request: &[u8]) -> bool {
    let Some((command, parameters)) = request.split_first() else {
        return false;
    };

    match CommandCode::from_u8(*command) {
        Some(
            CommandCode::GetInfo
            | CommandCode::MakeCredential
            | CommandCode::GetAssertion
            | CommandCode::GetNextAssertion,
        ) => true,
        Some(CommandCode::ClientPin) => {
            let subcommand = MapParser::from_bytes(parameters)
                .and_then(|parameters| parameters.get::<u8>(CLIENT_PIN_SUBCOMMAND));

            subcommand == Ok(GET_KEY_AGREEMENT)
        }
        _ => false,
    }
}

/// Whether a request makes a passkey or signs with one when it succeeds.
fn uses_passkey(request: &[u8]) -> bool {
    let command = request.first().copied().and_then(CommandCode::from_u8);

    matches!(
        command,
        Some(
            CommandCode::MakeCredential | CommandCode::GetAssertion | CommandCode::GetNextAssertion
        )
    )
}

/// Whether a request is the touch request of Chromium: a `makeCredential` for the site `.dummy`.
fn is_touch_request(request: &[u8]) -> bool {
    let command = request.first().copied().and_then(CommandCode::from_u8);

    command == Some(CommandCode::MakeCredential) && site_of(request).as_deref() == Some(TOUCH_SITE)
}

/// Whether a request is a login that asks for user presence.
///
/// A `getAssertion` asks for it unless its option `up` is false. Chromium probes with `up` false.
fn is_login_with_presence(request: &[u8]) -> bool {
    let Some((command, parameters)) = request.split_first() else {
        return false;
    };
    if CommandCode::from_u8(*command) != Some(CommandCode::GetAssertion) {
        return false;
    }

    let options = MapParser::from_bytes(parameters)
        .ok()
        .and_then(|parameters| parameters.get_raw(GET_ASSERTION_OPTIONS));
    let Some(cbor::Value::Map(options)) = options else {
        return true;
    };

    !options.iter().any(|(name, value)| {
        matches!((name, value), (cbor::Value::Text(name), cbor::Value::Bool(false)) if name == "up")
    })
}

// @lat: [[architecture#Contracts#What a browser sees]]
/// What a browser sees of the security key.
fn config() -> AuthenticatorConfig {
    let options = AuthenticatorOptions {
        rk: true,
        up: true,
        uv: Some(true),
        always_uv: true,
        ..AuthenticatorOptions::default()
    };
    let mut config = AuthenticatorConfig::new()
        .with_options(options)
        .with_extensions(vec![CRED_PROTECT.to_owned(), HMAC_SECRET.to_owned()])
        .with_algorithms(vec![ML_DSA_65, ML_DSA_44, EDDSA, ES256])
        .with_force_resident_keys(true)
        .with_constant_sign_count(true)
        .with_default_credential_backup_state(CredentialBackupState::Eligible);
    config.pin_uv_auth_protocols = vec![2];

    config
}

// @lat: [[architecture#Key abstractions#The security key]]
/// The security key that a browser sees, between two requests.
///
/// It holds what must outlive one request: the key agreement of `hmac-secret`, and the passkeys
/// that a `getNextAssertion` still has to answer with. Drop it when the server locks.
pub struct SecurityKey {
    dispatcher: CommandDispatcher<Callbacks>,
}

impl SecurityKey {
    pub fn new() -> Self {
        let authenticator = Authenticator::new(config(), Callbacks::default());

        Self {
            dispatcher: CommandDispatcher::new(authenticator),
        }
    }

    /// Runs one CTAP request: the command byte, then the CBOR parameters.
    ///
    /// The session is the passkeys of the site of the request, which [`site_of`] reads. `now` is
    /// the seconds since the Unix epoch.
    pub fn answer(&mut self, request: &[u8], session: Vec<Passkey>, now: u64) -> Answer {
        if !runs(request) {
            return Answer::without_change(Some(vec![StatusCode::OperationDenied.to_u8()]));
        }
        if is_touch_request(request) {
            return Answer::without_change(None);
        }

        *self.callbacks().session() = Session {
            passkeys: session,
            now,
            ..Session::default()
        };
        let result = self.dispatcher.dispatch(request);
        let session = mem::take(&mut *self.callbacks().session());

        let used_passkey = result.is_ok() && uses_passkey(request);
        let response = match result {
            Ok(data) => Some([&[StatusCode::Success.to_u8()], data.as_slice()].concat()),
            Err(StatusCode::NoCredentials) if is_login_with_presence(request) => None,
            Err(status) => Some(vec![status.to_u8()]),
        };

        Answer {
            response,
            store: session.store,
            delete: session.delete,
            used_passkey,
        }
    }

    fn callbacks(&self) -> &Callbacks {
        self.dispatcher.authenticator().callbacks()
    }
}

impl Default for SecurityKey {
    fn default() -> Self {
        Self::new()
    }
}
