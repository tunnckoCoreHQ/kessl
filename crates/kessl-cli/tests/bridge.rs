//! The bridge, driven through a fake device and a local fake server, and the flags of the command
//! `kessl bridge`.
#![cfg(all(feature = "bridge", target_os = "linux"))]

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use kessl_cli::bridge::{self, Device, Server};
use kessl_core::client::Address;
use kessl_core::settings::{Program, Setting};
use soft_fido2_transport::ctaphid::BROADCAST_CID;
use soft_fido2_transport::{Cmd, Error, Message, Packet, Result};

const CLIENT_TOKEN: &str = "the-client-token";
const CHANNEL: u32 = 0x0102_0304;
const SERVER_TIMEOUT: Duration = Duration::from_secs(5);
const WAIT: Duration = Duration::from_secs(5);

/// The device as the bridge holds it. The other side is a [`Browser`].
struct FakeDevice {
    from_browser: Receiver<[u8; 64]>,
    to_browser: Sender<(Instant, [u8; 64])>,
}

impl Device for FakeDevice {
    fn read(&mut self) -> Result<Option<[u8; 64]>> {
        match self.from_browser.try_recv() {
            Ok(packet) => Ok(Some(packet)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(Error::Other("the test is over".to_string())),
        }
    }

    fn write(&mut self, packet: &[u8; 64]) -> Result<()> {
        self.to_browser
            .send((Instant::now(), *packet))
            .map_err(|_| Error::Other("the test is over".to_string()))
    }
}

/// The browser side of a device: it sends requests as packets, and it gets each packet of the
/// bridge with the time of its write.
struct Browser {
    to_bridge: Sender<[u8; 64]>,
    from_bridge: Receiver<(Instant, [u8; 64])>,
}

impl Browser {
    /// Sends one message, and returns the number of its packets.
    fn send(&self, channel: u32, cmd: Cmd, data: &[u8]) -> usize {
        let packets = Message::new(channel, cmd, data.to_vec(), None)
            .to_packets()
            .unwrap();
        for packet in &packets {
            self.to_bridge.send(*packet.as_bytes()).unwrap();
        }

        packets.len()
    }

    /// Receives every packet of one answer.
    fn receive_packets(&self) -> Vec<(Instant, Packet)> {
        let mut packets = vec![self.receive_packet()];
        let length = usize::from(packets[0].1.payload_len().unwrap());

        let mut received = packets[0].1.payload().len();
        while received < length {
            let next = self.receive_packet();
            received += next.1.payload().len();
            packets.push(next);
        }

        packets
    }

    fn receive_packet(&self) -> (Instant, Packet) {
        let (written, bytes) = self
            .from_bridge
            .recv_timeout(WAIT)
            .expect("the bridge wrote no packet");

        (written, Packet::from_bytes(bytes))
    }

    /// Receives the first answer of one packet that is no keepalive packet, as a message.
    fn receive_after_keepalives(&self) -> Message {
        loop {
            let (_, packet) = self.receive_packet();
            if packet.cmd() != Some(Cmd::Keepalive) {
                return Message::from_packets(&[packet], None).unwrap();
            }
        }
    }

    /// Whether the bridge writes no packet for 300 milliseconds.
    fn gets_nothing(&self) -> bool {
        self.from_bridge
            .recv_timeout(Duration::from_millis(300))
            .is_err()
    }

    /// Receives one answer as a message.
    fn receive(&self) -> Message {
        let packets: Vec<Packet> = self
            .receive_packets()
            .into_iter()
            .map(|(_, packet)| packet)
            .collect();

        Message::from_packets(&packets, None).unwrap()
    }
}

/// Starts the bridge on a fake device, and returns the browser side of the device.
fn start_bridge(server: Server) -> Browser {
    let (to_bridge, from_browser) = mpsc::channel();
    let (to_browser, from_bridge) = mpsc::channel();
    let device = FakeDevice {
        from_browser,
        to_browser,
    };
    thread::spawn(move || bridge::run(device, server));

    Browser {
        to_bridge,
        from_bridge,
    }
}

/// Opens the hidraw device with this name, the way a browser does. The kernel makes it a moment
/// after the device.
fn open_hidraw(name: &str) -> File {
    let wanted = format!("HID_NAME={name}");
    let deadline = Instant::now() + WAIT;

    loop {
        let hidraw = fs::read_dir("/sys/class/hidraw")
            .unwrap()
            .map(|entry| entry.unwrap())
            .find(|entry| {
                fs::read_to_string(entry.path().join("device/uevent"))
                    .is_ok_and(|uevent| uevent.lines().any(|line| line == wanted))
            })
            .and_then(|entry| {
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(Path::new("/dev").join(entry.file_name()))
                    .ok()
            });
        if let Some(hidraw) = hidraw {
            return hidraw;
        }

        assert!(
            Instant::now() < deadline,
            "no hidraw device with the name {name} opens"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

/// The browser side of a real device: the packets go through its hidraw device.
fn browser_on_hidraw(hidraw: File) -> Browser {
    let (to_bridge, packets) = mpsc::channel::<[u8; 64]>();
    let (got, from_bridge) = mpsc::channel();

    let mut writer = hidraw.try_clone().unwrap();
    thread::spawn(move || {
        for packet in packets {
            // A write to hidraw starts with the report number, and the security key has none.
            let mut report = vec![0x00];
            report.extend_from_slice(&packet);
            writer.write_all(&report).unwrap();
        }
    });

    let mut reader = hidraw;
    thread::spawn(move || {
        loop {
            let mut packet = [0u8; 64];
            reader.read_exact(&mut packet).unwrap();
            if got.send((Instant::now(), packet)).is_err() {
                return;
            }
        }
    });

    Browser {
        to_bridge,
        from_bridge,
    }
}

/// What a fake server got in one request.
struct Request {
    method: String,
    path: String,
    authorization: Option<String>,
    content_type: Option<String>,
    body: Vec<u8>,
}

/// Starts a fake server that gives the same answer to every request. Returns its address and the
/// requests that it got.
fn fake_server(status: u16, answer: Vec<u8>) -> (Address, Receiver<Request>) {
    slow_fake_server(Duration::ZERO, status, answer)
}

/// Starts a fake server that works this long on every request before it gives its answer.
fn slow_fake_server(work: Duration, status: u16, answer: Vec<u8>) -> (Address, Receiver<Request>) {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let address = Address::Url(format!("http://{}", server.server_addr()));
    let (got, requests) = mpsc::channel();

    thread::spawn(move || {
        for mut request in server.incoming_requests() {
            let mut body = Vec::new();
            request.as_reader().read_to_end(&mut body).unwrap();
            let header = |name: &'static str| {
                request
                    .headers()
                    .iter()
                    .find(|header| header.field.equiv(name))
                    .map(|header| header.value.to_string())
            };
            let _ = got.send(Request {
                method: request.method().to_string(),
                path: request.url().to_string(),
                authorization: header("Authorization"),
                content_type: header("Content-Type"),
                body,
            });

            thread::sleep(work);
            let response = tiny_http::Response::from_data(answer.clone()).with_status_code(status);
            request.respond(response).unwrap();
        }
    });

    (address, requests)
}

/// Starts a server that reads one request and gives no answer. The receiver gets a value when the
/// bridge closes the connection of that request.
fn server_that_never_answers() -> (Address, Receiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = Address::Url(format!("http://{}", listener.local_addr().unwrap()));
    let (closed, when_closed) = mpsc::channel();

    thread::spawn(move || {
        let (mut connection, _) = listener.accept().unwrap();
        let mut request = [0u8; 1024];
        // A read gives no byte when the other side closed the connection.
        while connection.read(&mut request).is_ok_and(|read| read > 0) {}

        let _ = closed.send(());
    });

    (address, when_closed)
}

/// The longest CTAP response of 92 packets: the first packet holds 57 bytes of it, and each of
/// the 91 others holds 59.
fn answer_of_92_packets() -> Vec<u8> {
    (0..57 + 91 * 59).map(|index| (index % 251) as u8).collect()
}

#[test]
fn a_request_of_several_packets_reaches_the_server_as_one_body_with_the_client_token() {
    let (address, requests) = fake_server(200, vec![0x00]);
    let browser = start_bridge(Server::new(&address, CLIENT_TOKEN, SERVER_TIMEOUT));
    let request: Vec<u8> = (1..=150).collect();

    let packets = browser.send(CHANNEL, Cmd::Cbor, &request);
    browser.receive();

    assert_eq!(packets, 3);
    let got: Vec<Request> = requests.try_iter().collect();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].method, "POST");
    assert_eq!(got[0].path, "/v1/ctap");
    assert_eq!(
        got[0].authorization.as_deref(),
        Some("Bearer the-client-token")
    );
    assert_eq!(
        got[0].content_type.as_deref(),
        Some("application/octet-stream")
    );
    assert_eq!(got[0].body, request);
}

#[test]
fn an_answer_of_92_packets_comes_back_complete_in_order_and_with_the_pause() {
    let answer = answer_of_92_packets();
    let (address, _requests) = fake_server(200, answer.clone());
    let browser = start_bridge(Server::new(&address, CLIENT_TOKEN, SERVER_TIMEOUT));

    browser.send(CHANNEL, Cmd::Cbor, &[0x01]);
    let written = browser.receive_packets();

    assert_eq!(written.len(), 92);
    let packets: Vec<Packet> = written.iter().map(|(_, packet)| packet.clone()).collect();
    let message = Message::from_packets(&packets, None).unwrap();
    assert_eq!(message.cid, CHANNEL);
    assert_eq!(message.cmd, Cmd::Cbor);
    assert_eq!(message.data, answer);
    for pair in written.windows(2) {
        let pause = pair[1].0.duration_since(pair[0].0);
        assert!(pause >= Duration::from_millis(1), "the pause was {pause:?}");
    }
}

#[test]
fn any_answer_of_the_server_but_200_and_202_gives_the_one_byte_0x7f() {
    for status in [204, 401, 423, 500] {
        let (address, _requests) = fake_server(status, b"not a CTAP response".to_vec());
        let browser = start_bridge(Server::new(&address, CLIENT_TOKEN, SERVER_TIMEOUT));

        browser.send(CHANNEL, Cmd::Cbor, &[0x04]);
        let answer = browser.receive();

        assert_eq!(answer.cmd, Cmd::Cbor, "the answer for the status {status}");
        assert_eq!(answer.data, [0x7F], "the answer for the status {status}");
    }
}

#[test]
fn while_the_server_works_the_bridge_sends_keepalives_and_then_the_answer() {
    let work = Duration::from_millis(450);
    let (address, _requests) = slow_fake_server(work, 200, vec![0x00, 0xA0]);
    let browser = start_bridge(Server::new(&address, CLIENT_TOKEN, SERVER_TIMEOUT));

    browser.send(CHANNEL, Cmd::Cbor, &[0x04]);
    let sent = Instant::now();
    let keepalives: Vec<(Instant, Packet)> = (0..3).map(|_| browser.receive_packet()).collect();
    let answer = browser.receive_after_keepalives();

    let first_pause = keepalives[0].0.duration_since(sent);
    assert!(
        first_pause >= Duration::from_millis(100),
        "the first keepalive came after {first_pause:?}"
    );
    for (_, packet) in &keepalives {
        assert_eq!(packet.cid(), CHANNEL);
        assert_eq!(packet.cmd(), Some(Cmd::Keepalive));
        assert_eq!(packet.payload_len(), Some(1));
        assert_eq!(packet.payload()[0], 0x01, "the security key works");
    }
    for pair in keepalives.windows(2) {
        let pause = pair[1].0.duration_since(pair[0].0);
        assert!(
            pause >= Duration::from_millis(100),
            "the pause was {pause:?}"
        );
    }
    assert_eq!(answer.cid, CHANNEL);
    assert_eq!(answer.cmd, Cmd::Cbor);
    assert_eq!(answer.data, [0x00, 0xA0]);
    assert!(browser.gets_nothing(), "a packet after the answer");
}

#[test]
fn a_cancel_of_the_browser_ends_the_call_to_the_server() {
    let (address, when_closed) = server_that_never_answers();
    // The bridge waits for this server longer than the test waits, so only the cancel can end
    // the call in the time of the test.
    let server = Server::new(&address, CLIENT_TOKEN, Duration::from_secs(120));
    let browser = start_bridge(server);

    browser.send(CHANNEL, Cmd::Cbor, &[0x04]);
    let (_, keepalive) = browser.receive_packet();
    browser.send(CHANNEL, Cmd::Cancel, &[]);
    let canceled = browser.receive_after_keepalives();

    assert_eq!(keepalive.cmd(), Some(Cmd::Keepalive));
    assert_eq!(canceled.cid, CHANNEL);
    assert_eq!(canceled.cmd, Cmd::Cbor);
    assert_eq!(canceled.data, [0x2D]);
    when_closed
        .recv_timeout(WAIT)
        .expect("the bridge kept the call to the server");
    assert!(browser.gets_nothing(), "a packet after the cancel");
}

#[test]
fn every_other_packet_runs_while_the_server_works() {
    let work = Duration::from_millis(450);
    let (address, _requests) = slow_fake_server(work, 200, vec![0x00]);
    let browser = start_bridge(Server::new(&address, CLIENT_TOKEN, SERVER_TIMEOUT));
    let nonce = [1, 2, 3, 4, 5, 6, 7, 8];

    browser.send(CHANNEL, Cmd::Cbor, &[0x04]);
    browser.send(CHANNEL + 1, Cmd::Cancel, &[]);
    browser.send(BROADCAST_CID, Cmd::Init, &nonce);
    let init = browser.receive_after_keepalives();
    let (_, still_works) = browser.receive_packet();
    let answer = browser.receive_after_keepalives();

    assert_eq!(init.cmd, Cmd::Init);
    assert_eq!(init.data[..8], nonce);
    assert_eq!(still_works.cid(), CHANNEL);
    assert_eq!(still_works.cmd(), Some(Cmd::Keepalive));
    assert_eq!(answer.cid, CHANNEL);
    assert_eq!(answer.cmd, Cmd::Cbor);
    assert_eq!(answer.data, [0x00]);
}

#[test]
fn on_202_the_bridge_writes_no_answer_and_sends_keepalives_until_the_browser_cancels() {
    let (address, _requests) = fake_server(202, Vec::new());
    let browser = start_bridge(Server::new(&address, CLIENT_TOKEN, SERVER_TIMEOUT));

    browser.send(CHANNEL, Cmd::Cbor, &[0x02]);
    let keepalives: Vec<(Instant, Packet)> = (0..4).map(|_| browser.receive_packet()).collect();
    browser.send(CHANNEL, Cmd::Cancel, &[]);
    let canceled = browser.receive_after_keepalives();

    for (_, packet) in &keepalives {
        assert_eq!(packet.cid(), CHANNEL);
        assert_eq!(packet.cmd(), Some(Cmd::Keepalive));
        assert_eq!(packet.payload_len(), Some(1));
        assert_eq!(packet.payload()[0], 0x02, "user presence needed");
    }
    for pair in keepalives.windows(2) {
        let pause = pair[1].0.duration_since(pair[0].0);
        assert!(
            pause >= Duration::from_millis(100) && pause < Duration::from_secs(1),
            "the pause was {pause:?}"
        );
    }
    assert_eq!(canceled.cid, CHANNEL);
    assert_eq!(canceled.cmd, Cmd::Cbor);
    assert_eq!(canceled.data, [0x2D]);
    assert!(browser.gets_nothing(), "a packet after the cancel");
}

#[test]
fn a_packet_on_another_channel_does_not_end_the_silence() {
    let (address, _requests) = fake_server(202, Vec::new());
    let browser = start_bridge(Server::new(&address, CLIENT_TOKEN, SERVER_TIMEOUT));
    let nonce = [1, 2, 3, 4, 5, 6, 7, 8];

    browser.send(CHANNEL, Cmd::Cbor, &[0x02]);
    browser.receive_packet();
    browser.send(CHANNEL + 1, Cmd::Cancel, &[]);
    browser.send(BROADCAST_CID, Cmd::Init, &nonce);
    let init = browser.receive_after_keepalives();
    let (_, still_silent) = browser.receive_packet();
    browser.send(CHANNEL, Cmd::Cancel, &[]);
    let canceled = browser.receive_after_keepalives();

    assert_eq!(init.cmd, Cmd::Init);
    assert_eq!(init.data[..8], nonce);
    assert_eq!(still_silent.cid(), CHANNEL);
    assert_eq!(still_silent.cmd(), Some(Cmd::Keepalive));
    assert_eq!(canceled.cid, CHANNEL);
    assert_eq!(canceled.data, [0x2D]);
}

#[test]
fn two_channels_are_silent_at_once_and_each_ends_with_its_own_cancel() {
    let (address, _requests) = fake_server(202, Vec::new());
    let browser = start_bridge(Server::new(&address, CLIENT_TOKEN, SERVER_TIMEOUT));
    let other = CHANNEL + 1;

    browser.send(CHANNEL, Cmd::Cbor, &[0x02]);
    browser.send(other, Cmd::Cbor, &[0x02]);
    browser.send(other, Cmd::Cancel, &[]);
    let canceled = browser.receive_after_keepalives();
    let (_, still_silent) = browser.receive_packet();
    browser.send(CHANNEL, Cmd::Cancel, &[]);
    let last = browser.receive_after_keepalives();

    assert_eq!(canceled.cid, other);
    assert_eq!(canceled.data, [0x2D]);
    assert_eq!(still_silent.cid(), CHANNEL);
    assert_eq!(still_silent.cmd(), Some(Cmd::Keepalive));
    assert_eq!(last.cid, CHANNEL);
    assert_eq!(last.data, [0x2D]);
    assert!(browser.gets_nothing(), "a packet after the two cancels");
}

#[test]
fn a_server_that_is_down_gives_the_one_byte_0x7f() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = Address::Url(format!("http://{}", listener.local_addr().unwrap()));
    drop(listener);
    let browser = start_bridge(Server::new(&address, CLIENT_TOKEN, SERVER_TIMEOUT));

    browser.send(CHANNEL, Cmd::Cbor, &[0x04]);
    let answer = browser.receive();

    assert_eq!(answer.cmd, Cmd::Cbor);
    assert_eq!(answer.data, [0x7F]);
}

#[test]
fn a_server_that_does_not_answer_gives_the_one_byte_0x7f() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = Address::Url(format!("http://{}", listener.local_addr().unwrap()));
    let timeout = Duration::from_millis(100);
    let browser = start_bridge(Server::new(&address, CLIENT_TOKEN, timeout));

    browser.send(CHANNEL, Cmd::Cbor, &[0x04]);
    let answer = browser.receive_after_keepalives();

    assert_eq!(answer.cmd, Cmd::Cbor);
    assert_eq!(answer.data, [0x7F]);
}

#[test]
fn an_answer_too_long_for_ctaphid_gives_a_ctaphid_error() {
    let (address, _requests) = fake_server(200, vec![0x00; 8000]);
    let browser = start_bridge(Server::new(&address, CLIENT_TOKEN, SERVER_TIMEOUT));

    browser.send(CHANNEL, Cmd::Cbor, &[0x04]);
    let answer = browser.receive();

    assert_eq!(answer.cid, CHANNEL);
    assert_eq!(answer.cmd, Cmd::Error);
    assert_eq!(answer.data, [0x7F]);
}

#[test]
fn init_and_ping_are_answered_without_the_server() {
    let (address, requests) = fake_server(200, vec![0x00]);
    let browser = start_bridge(Server::new(&address, CLIENT_TOKEN, SERVER_TIMEOUT));
    let nonce = [1, 2, 3, 4, 5, 6, 7, 8];

    browser.send(BROADCAST_CID, Cmd::Init, &nonce);
    let init = browser.receive();
    browser.send(CHANNEL, Cmd::Ping, b"kessl");
    let ping = browser.receive();

    assert_eq!(init.cid, BROADCAST_CID);
    assert_eq!(init.cmd, Cmd::Init);
    assert_eq!(init.data.len(), 17);
    assert_eq!(init.data[..8], nonce);
    assert_eq!(ping.cid, CHANNEL);
    assert_eq!(ping.cmd, Cmd::Ping);
    assert_eq!(ping.data, b"kessl");
    assert!(requests.try_recv().is_err());
}

#[test]
fn a_u2f_message_is_refused_without_the_server() {
    let (address, requests) = fake_server(200, vec![0x00]);
    let browser = start_bridge(Server::new(&address, CLIENT_TOKEN, SERVER_TIMEOUT));
    let u2f_version = [0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00];

    browser.send(CHANNEL, Cmd::Msg, &u2f_version);
    let answer = browser.receive();

    assert_eq!(answer.cmd, Cmd::Error);
    assert!(requests.try_recv().is_err());
}

#[test]
#[ignore = "needs /dev/uhid, and read and write access to the hidraw device of the security key"]
fn the_device_on_uhid_is_named_kessl_and_carries_an_answer_of_92_packets() {
    let answer = answer_of_92_packets();
    let (address, _requests) = fake_server(200, answer.clone());
    let server = Server::new(&address, CLIENT_TOKEN, SERVER_TIMEOUT);
    let device = bridge::make_device("default").unwrap();
    thread::spawn(move || bridge::run(device, server));
    let browser = browser_on_hidraw(open_hidraw("kessl"));

    browser.send(CHANNEL, Cmd::Cbor, &[0x01]);
    let message = browser.receive();

    assert_eq!(message.cmd, Cmd::Cbor);
    assert_eq!(message.data, answer);
}

/// The command `kessl bridge` with a config home, and with no variable of a setting from the test
/// run.
fn binary(config_home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kessl"));
    command
        .arg("bridge")
        .env("XDG_CONFIG_HOME", config_home)
        .env("XDG_RUNTIME_DIR", "/run/user/1000");
    for setting in Setting::ALL {
        command.env_remove(setting.variable());
    }

    command
}

/// Runs a command of the binary that must stop, and returns why it stops.
fn why_it_stops(command: &mut Command) -> String {
    let stopped = command.output().unwrap();

    assert!(!stopped.status.success());
    String::from_utf8(stopped.stderr).unwrap()
}

/// Runs the binary with a config home that holds no pairing, and returns why it stops.
fn why_the_binary_stops(flags: &[&str]) -> String {
    why_it_stops(binary(Path::new("/no-config-home")).args(flags))
}

/// A config home in the temp folder of the tests, with the folder of the vault `work`.
fn config_home_with_work(name: &str) -> (PathBuf, PathBuf) {
    let config_home = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let folder = config_home.join("kessl/work");
    fs::create_dir_all(&folder).unwrap();

    (config_home, folder)
}

/// Writes the pairing of the bridge with the vault `work`, with this address of a server.
fn pair_with_work(config_home: &Path, server: &str) {
    let folder = config_home.join("kessl-client/work");
    fs::create_dir_all(&folder).unwrap();
    let pairing = serde_json::json!({
        "server": server,
        "token": "t",
        "id": "i",
        "name": "n",
        "access": "sign",
    });

    fs::write(folder.join("kessl-bridge.json"), pairing.to_string()).unwrap();
}

#[test]
fn a_bridge_that_did_not_pair_pairs_over_the_socket_or_says_how_to_pair() {
    let over_the_socket = why_the_binary_stops(&[]);
    assert!(
        over_the_socket.contains("cannot reach the server at /run/user/1000/kessl/default.sock"),
        "{over_the_socket}"
    );

    let over_the_network =
        why_the_binary_stops(&["--vault", "work", "--server", "http://127.0.0.1:9"]);
    assert!(
        over_the_network.contains("`kessl bridge pair <url>`"),
        "{over_the_network}"
    );
}

#[test]
fn the_bridge_token_file_flag_wins_over_the_pairing() {
    let reason = why_the_binary_stops(&[
        "--vault",
        "work",
        "--bridge-token-file",
        "/no-folder/own.token",
    ]);

    assert!(reason.contains("/no-folder/own.token"), "{reason}");
    assert!(!reason.contains("pair"), "{reason}");
}

#[test]
fn the_bridge_token_file_comes_from_the_flag_then_the_variable_then_the_config_file() {
    let (config_home, folder) = config_home_with_work("token-file");
    let config = "bridge-token-file = \"/of-the-file/own.token\"\n";
    fs::write(folder.join("config.toml"), config).unwrap();
    let work = || {
        let mut command = binary(&config_home);
        command.args(["--vault", "work"]);

        command
    };

    let by_file = why_it_stops(&mut work());
    assert!(by_file.contains("/of-the-file/own.token"), "{by_file}");

    let variable = ("KESSL_BRIDGE_TOKEN_FILE", "/of-the-variable/own.token");
    let by_variable = why_it_stops(work().env(variable.0, variable.1));
    assert!(
        by_variable.contains("/of-the-variable/own.token"),
        "{by_variable}"
    );

    let flag = ["--bridge-token-file", "/of-the-flag/own.token"];
    let by_flag = why_it_stops(work().args(flag).env(variable.0, variable.1));
    assert!(by_flag.contains("/of-the-flag/own.token"), "{by_flag}");
}

#[test]
fn a_dir_holds_the_config_file_of_the_bridge() {
    let (_, own) = config_home_with_work("own-dir");
    fs::write(
        own.join("config.toml"),
        "server = \"http://127.0.0.1:7500\"\n",
    )
    .unwrap();
    let own = own.to_str().unwrap();

    let by_flag = why_the_binary_stops(&["--dir", own]);
    let by_variable = why_it_stops(binary(Path::new("/no-config-home")).env("KESSL_DIR", own));

    for reason in [by_flag, by_variable] {
        assert!(
            reason.contains("the server is http://127.0.0.1:7500\n"),
            "{reason}"
        );
        assert!(reason.contains("`kessl bridge pair <url>`"), "{reason}");
    }
}

#[test]
fn a_config_file_with_a_key_that_is_no_setting_stops_the_bridge() {
    let (config_home, folder) = config_home_with_work("no-setting");
    fs::write(
        folder.join("config.toml"),
        "sever = \"http://127.0.0.1:9\"\n",
    )
    .unwrap();

    let reason = why_it_stops(binary(&config_home).args(["--vault", "work"]));

    assert!(reason.contains("`sever` is no setting"), "{reason}");
    assert!(!reason.contains("the server is"), "{reason}");
}

#[test]
fn a_bad_vault_name_is_refused() {
    let too_long = "a".repeat(65);

    for name in ["", "Work", "a b", "a/b", "..", "ä", &too_long] {
        let reason = why_the_binary_stops(&[&format!("--vault={name}")]);

        assert!(reason.contains("--vault"), "{name:?}: {reason}");
        assert!(!reason.contains("the server is"), "{name:?}: {reason}");
    }
}

#[test]
fn the_device_is_named_kessl_for_the_default_vault_and_names_every_other_vault() {
    assert_eq!(bridge::device_name("default"), "kessl");
    assert_eq!(bridge::device_name("work"), "kessl (work)");
}

#[test]
fn the_server_comes_from_the_flag_then_the_variable_then_the_config_file_then_the_pairing() {
    let (config_home, folder) = config_home_with_work("socket-of-the-vault");
    let _ = fs::remove_file(folder.join("config.toml"));
    let _ = fs::remove_dir_all(config_home.join("kessl-client"));
    // The token file stops the bridge before it pairs or makes a device.
    let work = || {
        let mut command = binary(&config_home);
        command.args([
            "--vault",
            "work",
            "--bridge-token-file",
            "/no-folder/own.token",
        ]);

        command
    };

    let socket = why_it_stops(&mut work());
    assert!(
        socket.contains("the server is /run/user/1000/kessl/work.sock\n"),
        "{socket}"
    );

    pair_with_work(&config_home, "http://127.0.0.1:7400");
    let by_pairing = why_it_stops(&mut work());
    assert!(
        by_pairing.contains("the server is http://127.0.0.1:7400\n"),
        "{by_pairing}"
    );

    fs::write(
        folder.join("config.toml"),
        "server = \"http://127.0.0.1:7500/\"\n",
    )
    .unwrap();
    let by_file = why_it_stops(&mut work());
    assert!(
        by_file.contains("the server is http://127.0.0.1:7500\n"),
        "{by_file}"
    );

    let variable = ("KESSL_SERVER", "http://127.0.0.1:7600");
    let by_variable = why_it_stops(work().env(variable.0, variable.1));
    assert!(
        by_variable.contains("the server is http://127.0.0.1:7600\n"),
        "{by_variable}"
    );

    let flag = ["--server", "http://127.0.0.1:9"];
    let by_flag = why_it_stops(work().args(flag).env(variable.0, variable.1));
    assert!(
        by_flag.contains("the server is http://127.0.0.1:9\n"),
        "{by_flag}"
    );

    let default =
        why_it_stops(binary(&config_home).args(["--bridge-token-file", "/no-folder/own.token"]));
    assert!(
        default.contains("the server is /run/user/1000/kessl/default.sock\n"),
        "{default}"
    );
}

#[test]
fn the_binary_stops_when_its_user_has_no_runtime_folder_and_nothing_gives_an_address() {
    let (config_home, folder) = config_home_with_work("no-runtime-folder");
    let _ = fs::remove_file(folder.join("config.toml"));
    let _ = fs::remove_dir_all(config_home.join("kessl-client"));

    for runtime_folder in ["", "unset"] {
        let mut bridge = binary(&config_home);
        match runtime_folder {
            "unset" => bridge.env_remove("XDG_RUNTIME_DIR"),
            folder => bridge.env("XDG_RUNTIME_DIR", folder),
        };
        let reason = why_it_stops(&mut bridge);

        assert!(reason.contains("XDG_RUNTIME_DIR is not set"), "{reason}");
        assert!(!reason.contains("the server is"), "{reason}");
    }

    let flag = why_it_stops(
        binary(&config_home)
            .env_remove("XDG_RUNTIME_DIR")
            .args(["--server", "http://127.0.0.1:9"]),
    );
    assert!(
        flag.contains("the server is http://127.0.0.1:9\n"),
        "{flag}"
    );

    pair_with_work(&config_home, "http://127.0.0.1:7400");
    let by_pairing = why_it_stops(binary(&config_home).env_remove("XDG_RUNTIME_DIR").args([
        "--vault",
        "work",
        "--bridge-token-file",
        "/no-folder/own.token",
    ]));
    assert!(
        by_pairing.contains("the server is http://127.0.0.1:7400\n"),
        "{by_pairing}"
    );
}

#[test]
fn pair_sends_the_pairing_code_and_keeps_the_address_and_the_client_token() {
    let paired = br#"{"id":"0011223344556677","name":"bridge","access":"sign","paired":1,"expires":null,"token":"0011223344556677abc"}"#;
    let (address, requests) = fake_server(200, paired.to_vec());
    let address = address.to_string();
    let config_home = tempfile::tempdir().unwrap();

    let pair = binary(config_home.path())
        .args([
            "pair",
            &format!("{address}/#the-pairing-code"),
            "--vault",
            "work",
        ])
        .output()
        .unwrap();

    let note = String::from_utf8_lossy(&pair.stderr);
    assert!(pair.status.success(), "{note}");
    assert!(note.contains("as bridge, with the access sign"), "{note}");
    let got = requests.recv_timeout(WAIT).unwrap();
    assert_eq!(
        (got.method.as_str(), got.path.as_str()),
        ("POST", "/v1/pair")
    );
    assert_eq!(got.authorization, None);
    assert_eq!(got.body, br#"{"code":"the-pairing-code"}"#);
    let file = config_home
        .path()
        .join("kessl-client/work/kessl-bridge.json");
    let kept: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(kept["server"], address);
    assert_eq!(kept["token"], "0011223344556677abc");
    assert_eq!(kept["access"], "sign");
    let mode = fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_refused_pairing_code_keeps_no_pairing() {
    let refused =
        br#"{"error":"wrong_code","message":"the pairing code is wrong, was used, or ended"}"#;
    let (address, _requests) = fake_server(403, refused.to_vec());
    let address = address.to_string();
    let config_home = tempfile::tempdir().unwrap();

    let pair = binary(config_home.path())
        .args(["pair", &format!("{address}/#the-pairing-code")])
        .output()
        .unwrap();

    let reason = String::from_utf8_lossy(&pair.stderr);
    assert!(!pair.status.success());
    assert!(reason.contains("the pairing code is wrong"), "{reason}");
    assert!(!config_home.path().join("kessl-client").exists());
}

#[test]
fn the_flags_are_the_settings_of_the_bridge() {
    let help = Command::new(env!("CARGO_BIN_EXE_kessl"))
        .args(["bridge", "--help"])
        .output()
        .unwrap();
    let help = String::from_utf8(help.stdout).unwrap();

    for setting in Setting::ALL {
        let of_the_bridge = setting.programs().contains(&Program::Bridge);
        let flag = format!("{} <", setting.flag());
        assert_eq!(help.contains(&flag), of_the_bridge, "{flag}: {help}");
    }
    assert!(help.contains("KESSL_<NAME>"), "{help}");
}

#[test]
fn the_bridge_refuses_the_flags_of_the_client() {
    for (flag, given) in [
        ("--json", "--json"),
        ("--client-token-file", "--client-token-file=/own.token"),
    ] {
        for arguments in [["bridge", given], [given, "bridge"]] {
            let refused = Command::new(env!("CARGO_BIN_EXE_kessl"))
                .args(arguments)
                .output()
                .unwrap();

            let reason = String::from_utf8(refused.stderr).unwrap();
            assert_eq!(refused.status.code(), Some(2), "{arguments:?}: {reason}");
            assert!(
                reason.contains(&format!("the bridge takes no {flag}")),
                "{arguments:?}: {reason}"
            );
        }
    }
}
