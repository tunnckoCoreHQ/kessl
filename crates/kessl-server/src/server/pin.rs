//! The PIN of the user: how the server gets it and opens its server key with it, to unlock and to
//! confirm a new service key.

use std::sync::Arc;

use kessl_core::vault::{Access, Error as VaultError, KeyPair, KeyProtection, UnsealedServerKey};
use tokio::sync::Mutex;

use super::Error;
use crate::{Answer, Clock, Prompt, Reason};

/// The PINs that the user can try in the prompts of one request. After the last wrong one, the
/// server gives up as for a prompt that the user canceled.
const PIN_TRIES: u32 = 3;

/// The seconds that the server waits before it asks the user again, after prompts that opened
/// nothing.
const ASK_AGAIN_AFTER: u64 = 30;

/// The server key that the PIN of the host or of a request opened.
pub(crate) struct Opened {
    pub(crate) server_key: KeyPair,
    /// Whether the server key has a PIN, so that it has an idle lock.
    pub(crate) has_pin: bool,
}

// @lat: [[server#The prompt]]
/// The PIN of the user, and the sealed server key that it opens with the key protection.
///
/// The server asks its user through the prompt of its host, to unlock and to confirm each new
/// service key. One prompt shows at a time for both, and every other request waits for its
/// answer. The user has three tries in the prompts of one request. After prompts that opened
/// nothing, no prompt shows for 30 seconds. A host with no prompt takes the PIN that a request
/// sends.
pub(crate) struct UserPin {
    protection: Arc<dyn KeyProtection>,
    sealed_server_key: Vec<u8>,
    prompt: Option<Arc<dyn Prompt>>,
    clock: Arc<dyn Clock>,
    /// The time of the last prompts that opened nothing, in seconds since the Unix epoch. A
    /// request holds this mutex while its prompt shows, so one prompt shows at a time, and every
    /// other request waits here for its answer.
    last_refusal: Mutex<Option<u64>>,
}

impl UserPin {
    pub(crate) fn new(
        protection: Arc<dyn KeyProtection>,
        sealed_server_key: Vec<u8>,
        prompt: Option<Arc<dyn Prompt>>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            protection,
            sealed_server_key,
            prompt,
            clock,
            last_refusal: Mutex::new(None),
        }
    }

    /// Opens the server key with the PIN that the host or a request gave, and asks nobody. A
    /// server key with a PIN needs it here. A server key with no PIN takes none.
    pub(crate) fn open(&self, pin: Option<&str>) -> Result<Opened, Error> {
        let unsealed = self.unseal()?;
        let server_key = unsealed.open(pin)?;

        Ok(Opened {
            server_key,
            has_pin: unsealed.has_pin(),
        })
    }

    /// Asks the user for the PIN that unlocks the server, for a request that needs an entry while
    /// the server is locked, and gives `unlock` the server key that the PIN opened.
    ///
    /// The request waits for the prompt that shows first, and then `is_locked` says if the server
    /// is still locked. No prompt shows when the host has none, when the server key has no PIN,
    /// when the server is no longer locked, or less than 30 seconds after a refusal. Prompts that
    /// opened nothing and an `unlock` that fails are a refusal.
    pub(crate) async fn unlock<F, Fut>(&self, is_locked: impl Future<Output = bool>, unlock: F)
    where
        F: FnOnce(KeyPair) -> Fut,
        Fut: Future<Output = Result<(), Error>>,
    {
        let Some(prompt) = &self.prompt else {
            return;
        };

        let mut last_refusal = self.last_refusal.lock().await;
        if !is_locked.await || self.refused_lately(*last_refusal) {
            return;
        }

        let unlocked = async {
            let unsealed = self.unseal().ok().filter(UnsealedServerKey::has_pin)?;
            let server_key = server_key_from_prompt(prompt.as_ref(), Reason::Unlock, &unsealed);
            unlock(server_key.await?).await.ok()
        };
        if unlocked.await.is_none() {
            *last_refusal = Some(self.now());
        }
    }

    /// The server key that confirms a new service key, for that one request. It gives `None` for
    /// a server key with no PIN, which has no PIN to confirm with.
    ///
    /// A host with a prompt asks its user, also while the server is unlocked, and it takes no PIN
    /// from the request. It shows one prompt at a time and waits 30 seconds after a refusal, as
    /// for an unlock. A host with no prompt takes the PIN that the request sent.
    pub(crate) async fn confirm(
        &self,
        name: &str,
        access: Access,
        sent_pin: Option<&str>,
    ) -> Result<Option<KeyPair>, Error> {
        let unsealed = self.unseal()?;
        if !unsealed.has_pin() {
            return Ok(None);
        }

        let Some(prompt) = &self.prompt else {
            return Ok(Some(unsealed.open(sent_pin)?));
        };
        if sent_pin.is_some() {
            return Err(Error::PinInRequest);
        }

        let mut last_refusal = self.last_refusal.lock().await;
        if self.refused_lately(*last_refusal) {
            return Err(Error::NotConfirmed);
        }

        let reason = Reason::NewServiceKey { name, access };
        let Some(server_key) = server_key_from_prompt(prompt.as_ref(), reason, &unsealed).await
        else {
            *last_refusal = Some(self.now());
            return Err(Error::NotConfirmed);
        };

        Ok(Some(server_key))
    }

    /// The sealed server key, as the key protection unsealed it.
    fn unseal(&self) -> Result<UnsealedServerKey, Error> {
        let protection = self.protection.as_ref();

        Ok(UnsealedServerKey::unseal(
            protection,
            &self.sealed_server_key,
        )?)
    }

    /// Whether prompts that opened nothing were less than 30 seconds ago.
    fn refused_lately(&self, last_refusal: Option<u64>) -> bool {
        last_refusal.is_some_and(|refused| self.now().abs_diff(refused) < ASK_AGAIN_AFTER)
    }

    fn now(&self) -> u64 {
        self.clock.now().as_secs()
    }
}

/// Shows the prompt until a PIN opens the unsealed server key, and gives that key.
/// It gives up when the prompt gives no PIN, after the third wrong PIN, and when the server key
/// does not open for another reason.
async fn server_key_from_prompt(
    prompt: &dyn Prompt,
    reason: Reason<'_>,
    unsealed: &UnsealedServerKey,
) -> Option<KeyPair> {
    for tries in 0..PIN_TRIES {
        let Answer::Pin(pin) = prompt.ask(reason, tries > 0).await else {
            return None;
        };

        match unsealed.open(Some(&pin)) {
            Ok(server_key) => return Some(server_key),
            Err(VaultError::WrongPin) => continue,
            Err(_) => return None,
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::time::Duration;

    use kessl_core::vault::seal_server_key;
    use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
    use tokio::task::JoinHandle;
    use zeroize::Zeroizing;

    use super::*;

    const PIN: &str = "1234";
    const WRONG_PIN: &str = "4321";
    const NOW: u64 = 1_766_188_800;

    /// How long a prompt waits for the answer of the test. A prompt that the test did not expect
    /// gets none, so it fails the test after this time.
    const NO_ANSWER_AFTER: Duration = Duration::from_secs(10);

    /// A protection that seals nothing, for a machine with no TPM.
    struct Plain;

    impl KeyProtection for Plain {
        fn seal(&self, server_key: &[u8]) -> io::Result<Vec<u8>> {
            Ok(server_key.to_vec())
        }

        fn unseal(&self, sealed: &[u8]) -> io::Result<Vec<u8>> {
            Ok(sealed.to_vec())
        }
    }

    /// A clock that shows the seconds that the test set.
    struct FakeClock(AtomicU64);

    impl Clock for FakeClock {
        fn now(&self) -> Duration {
            Duration::from_secs(self.0.load(Ordering::SeqCst))
        }
    }

    /// A prompt that shows until the test gives its next answer. It notes each time it showed,
    /// and it fails the test when two prompts show at the same time or no answer comes.
    struct FakePrompt {
        answers: Mutex<UnboundedReceiver<Answer>>,
        next_answer: UnboundedSender<Answer>,
        /// The reason and the flag `wrong_pin` of each time that the prompt showed.
        shown: std::sync::Mutex<Vec<(String, bool)>>,
        showing: AtomicUsize,
    }

    /// One prompt on the screen, from the time it shows to the time the server drops it.
    struct Showing<'a>(&'a AtomicUsize);

    impl Drop for Showing<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl FakePrompt {
        fn new() -> Self {
            let (next_answer, answers) = mpsc::unbounded_channel();

            Self {
                answers: Mutex::new(answers),
                next_answer,
                shown: std::sync::Mutex::new(Vec::new()),
                showing: AtomicUsize::new(0),
            }
        }

        fn gives_the_pin(&self, pin: &str) {
            let pin = Answer::Pin(Zeroizing::new(pin.to_owned()));

            self.next_answer.send(pin).unwrap();
        }

        fn gives_nothing(&self) {
            self.next_answer.send(Answer::Nothing).unwrap();
        }

        fn shown(&self) -> Vec<(String, bool)> {
            self.shown.lock().unwrap().clone()
        }

        fn is_showing(&self) -> bool {
            self.showing.load(Ordering::SeqCst) == 1
        }
    }

    impl Prompt for FakePrompt {
        fn ask<'a>(
            &'a self,
            reason: Reason<'a>,
            wrong_pin: bool,
        ) -> Pin<Box<dyn Future<Output = Answer> + Send + 'a>> {
            Box::pin(async move {
                let before = self.showing.fetch_add(1, Ordering::SeqCst);
                let _showing = Showing(&self.showing);
                assert_eq!(before, 0, "two prompts show at the same time");
                let reason = match reason {
                    Reason::Unlock => "unlock".to_owned(),
                    Reason::NewServiceKey { name, .. } => format!("new service key {name}"),
                };
                self.shown.lock().unwrap().push((reason, wrong_pin));

                let answer = async { self.answers.lock().await.recv().await };
                let answer = tokio::time::timeout(NO_ANSWER_AFTER, answer).await;

                let answer = answer.expect("a prompt showed, and the test gave it no answer");
                answer.expect("the test holds the sender")
            })
        }
    }

    /// The PIN of a server whose host has a fake prompt and a fake clock.
    struct Machine {
        pin: Arc<UserPin>,
        prompt: Arc<FakePrompt>,
        clock: Arc<FakeClock>,
        server_key: KeyPair,
    }

    impl Machine {
        fn new(pin: Option<&str>, with_prompt: bool) -> Self {
            let server_key = KeyPair::generate();
            let sealed = seal_server_key(&Plain, &server_key, pin).unwrap();
            let prompt = Arc::new(FakePrompt::new());
            let clock = Arc::new(FakeClock(AtomicU64::new(NOW)));
            let host_prompt = with_prompt.then(|| prompt.clone() as Arc<dyn Prompt>);
            let pin = UserPin::new(Arc::new(Plain), sealed, host_prompt, clock.clone());

            Self {
                pin: Arc::new(pin),
                prompt,
                clock,
                server_key,
            }
        }

        fn with_prompt() -> Self {
            Self::new(Some(PIN), true)
        }

        fn later(&self, seconds: u64) {
            self.clock.0.fetch_add(seconds, Ordering::SeqCst);
        }

        /// Asks for the PIN to unlock, on a task of its own, and gives the server key that it
        /// unlocked with. The server is locked until then.
        fn unlocks(&self) -> JoinHandle<Option<String>> {
            self.unlocks_with(Ok(()))
        }

        /// As [`Self::unlocks`], with an unlock that ends with `result`.
        fn unlocks_with(&self, result: Result<(), Error>) -> JoinHandle<Option<String>> {
            let pin = self.pin.clone();

            tokio::spawn(async move {
                let mut unlocked_with = None;
                let unlock = |server_key: KeyPair| {
                    unlocked_with = Some(server_key.recipient());
                    async { result }
                };
                pin.unlock(async { true }, unlock).await;

                unlocked_with
            })
        }

        /// Asks to confirm a new service key, on a task of its own.
        fn confirms(&self, name: &str) -> JoinHandle<Result<Option<String>, Error>> {
            let pin = self.pin.clone();
            let name = name.to_owned();

            tokio::spawn(async move {
                let confirmed = pin.confirm(&name, Access::Read, None).await?;

                Ok(confirmed.map(|server_key| server_key.recipient()))
            })
        }

        async fn until_the_prompt_shows(&self) {
            while !self.prompt.is_showing() {
                tokio::task::yield_now().await;
            }
        }

        fn recipient(&self) -> Option<String> {
            Some(self.server_key.recipient())
        }
    }

    async fn let_the_tasks_run() {
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
    }

    fn unlock(wrong_pin: bool) -> (String, bool) {
        ("unlock".to_owned(), wrong_pin)
    }

    fn new_service_key(name: &str, wrong_pin: bool) -> (String, bool) {
        (format!("new service key {name}"), wrong_pin)
    }

    #[test]
    fn open_takes_the_pin_of_the_host_or_of_a_request_and_asks_nobody() {
        let machine = Machine::with_prompt();

        let opened = machine.pin.open(Some(PIN)).unwrap();

        assert_eq!(Some(opened.server_key.recipient()), machine.recipient());
        assert!(opened.has_pin);
        assert!(matches!(machine.pin.open(None), Err(Error::PinNeeded)));
        assert!(matches!(
            machine.pin.open(Some(WRONG_PIN)),
            Err(Error::WrongPin)
        ));
        assert!(machine.prompt.shown().is_empty());
    }

    #[test]
    fn open_takes_no_pin_for_a_server_key_with_none() {
        let machine = Machine::new(None, true);

        let opened = machine.pin.open(None).unwrap();

        assert_eq!(Some(opened.server_key.recipient()), machine.recipient());
        assert!(!opened.has_pin);
    }

    #[tokio::test]
    async fn the_pin_of_the_prompt_unlocks_with_the_server_key() {
        let machine = Machine::with_prompt();

        let unlocked = machine.unlocks();
        machine.prompt.gives_the_pin(PIN);

        assert_eq!(unlocked.await.unwrap(), machine.recipient());
        assert_eq!(machine.prompt.shown(), [unlock(false)]);
    }

    #[tokio::test]
    async fn a_wrong_pin_shows_the_prompt_again_and_the_third_ends_as_a_refusal() {
        let machine = Machine::with_prompt();

        let unlocked = machine.unlocks();
        for _ in 0..3 {
            machine.prompt.gives_the_pin(WRONG_PIN);
        }

        assert_eq!(unlocked.await.unwrap(), None);
        assert_eq!(
            machine.prompt.shown(),
            [unlock(false), unlock(true), unlock(true)]
        );

        let unlocked = machine.unlocks();
        assert_eq!(unlocked.await.unwrap(), None);
        assert_eq!(
            machine.prompt.shown().len(),
            3,
            "a prompt showed after a refusal"
        );
    }

    #[tokio::test]
    async fn a_refusal_of_an_unlock_shows_no_prompt_for_30_seconds_also_for_a_new_service_key() {
        let machine = Machine::with_prompt();

        let unlocked = machine.unlocks();
        machine.prompt.gives_nothing();
        assert_eq!(unlocked.await.unwrap(), None);

        machine.later(29);
        assert_eq!(machine.unlocks().await.unwrap(), None);
        let confirmed = machine.confirms("backup").await.unwrap();
        assert!(matches!(confirmed, Err(Error::NotConfirmed)));
        assert_eq!(machine.prompt.shown(), [unlock(false)]);

        machine.later(1);
        let unlocked = machine.unlocks();
        machine.prompt.gives_the_pin(PIN);
        assert_eq!(unlocked.await.unwrap(), machine.recipient());
        assert_eq!(machine.prompt.shown(), [unlock(false), unlock(false)]);
    }

    #[tokio::test]
    async fn a_refusal_of_a_new_service_key_shows_no_prompt_for_30_seconds_also_for_an_unlock() {
        let machine = Machine::with_prompt();

        let confirmed = machine.confirms("backup");
        machine.prompt.gives_nothing();
        assert!(matches!(confirmed.await.unwrap(), Err(Error::NotConfirmed)));

        machine.later(29);
        assert_eq!(machine.unlocks().await.unwrap(), None);
        assert_eq!(machine.prompt.shown(), [new_service_key("backup", false)]);

        machine.later(1);
        let confirmed = machine.confirms("backup");
        machine.prompt.gives_the_pin(PIN);
        assert_eq!(confirmed.await.unwrap().unwrap(), machine.recipient());
    }

    #[tokio::test]
    async fn an_unlock_that_fails_after_the_right_pin_is_a_refusal() {
        let machine = Machine::with_prompt();

        let unlocked = machine.unlocks_with(Err(Error::ServerKey));
        machine.prompt.gives_the_pin(PIN);
        unlocked.await.unwrap();

        assert_eq!(machine.unlocks().await.unwrap(), None);
        assert_eq!(machine.prompt.shown(), [unlock(false)]);
    }

    #[tokio::test]
    async fn one_prompt_shows_at_a_time_and_a_new_service_key_waits_for_the_unlock() {
        let machine = Machine::with_prompt();

        let unlocked = machine.unlocks();
        machine.until_the_prompt_shows().await;
        let confirmed = machine.confirms("backup");
        let_the_tasks_run().await;
        assert!(!confirmed.is_finished());
        assert_eq!(machine.prompt.shown(), [unlock(false)]);

        machine.prompt.gives_the_pin(PIN);
        assert_eq!(unlocked.await.unwrap(), machine.recipient());
        machine.prompt.gives_the_pin(PIN);
        assert_eq!(confirmed.await.unwrap().unwrap(), machine.recipient());
        assert_eq!(
            machine.prompt.shown(),
            [unlock(false), new_service_key("backup", false)]
        );
    }

    #[tokio::test]
    async fn a_request_that_waited_for_the_prompt_asks_nobody_when_the_server_is_unlocked() {
        let machine = Machine::with_prompt();

        let first = machine.unlocks();
        machine.until_the_prompt_shows().await;
        let pin = machine.pin.clone();
        let waiting = tokio::spawn(async move {
            let mut unlocked = false;
            let unlock = |_| {
                unlocked = true;
                async { Ok(()) }
            };
            pin.unlock(async { false }, unlock).await;

            unlocked
        });
        let_the_tasks_run().await;
        assert!(!waiting.is_finished());

        machine.prompt.gives_the_pin(PIN);

        assert_eq!(first.await.unwrap(), machine.recipient());
        assert!(!waiting.await.unwrap());
        assert_eq!(machine.prompt.shown(), [unlock(false)]);
    }

    #[tokio::test]
    async fn a_request_that_ended_while_its_prompt_showed_is_no_refusal() {
        let machine = Machine::with_prompt();

        let ended = machine.unlocks();
        machine.until_the_prompt_shows().await;
        ended.abort();
        let_the_tasks_run().await;
        assert!(!machine.prompt.is_showing(), "the prompt still shows");

        let unlocked = machine.unlocks();
        machine.prompt.gives_the_pin(PIN);

        assert_eq!(unlocked.await.unwrap(), machine.recipient());
        assert_eq!(machine.prompt.shown(), [unlock(false), unlock(false)]);
    }

    #[tokio::test]
    async fn a_host_with_a_prompt_takes_no_pin_in_the_request_for_a_new_service_key() {
        let machine = Machine::with_prompt();

        let confirmed = machine.pin.confirm("backup", Access::Read, Some(PIN)).await;

        assert!(matches!(confirmed, Err(Error::PinInRequest)));
        assert!(machine.prompt.shown().is_empty());
    }

    #[tokio::test]
    async fn a_host_with_no_prompt_unlocks_nothing_and_takes_the_pin_in_the_request() {
        let machine = Machine::new(Some(PIN), false);

        assert_eq!(machine.unlocks().await.unwrap(), None);
        let confirm = |pin| machine.pin.confirm("backup", Access::Read, pin);
        let confirmed = confirm(Some(PIN)).await.unwrap();
        assert_eq!(confirmed.map(|key| key.recipient()), machine.recipient());
        assert!(matches!(confirm(None).await, Err(Error::PinNeeded)));
        assert!(matches!(
            confirm(Some(WRONG_PIN)).await,
            Err(Error::WrongPin)
        ));
        assert!(machine.prompt.shown().is_empty());
    }

    #[tokio::test]
    async fn a_server_key_with_no_pin_asks_nobody() {
        let machine = Machine::new(None, true);

        assert_eq!(machine.unlocks().await.unwrap(), None);
        assert!(matches!(
            machine.confirms("backup").await.unwrap(),
            Ok(None)
        ));
        assert!(machine.prompt.shown().is_empty());
    }
}
