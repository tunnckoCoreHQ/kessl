//! The bridge of kessl: the client that the computer sees as a security key.
//!
//! It passes each CTAPHID `CBOR` message of a browser to a server and returns the answer. While
//! the server works on a request, it keeps the browser waiting with keepalive packets. When the
//! server tells it to stay silent, it writes no answer until the browser cancels the request. It
//! holds no key and has no passkey logic.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use kessl_core::client::Address;
use soft_fido2_transport::ctaphid::ErrorCode;
use soft_fido2_transport::{
    Cmd, CommandHandler, CtapHidHandler, Error, Message, Packet, Result, UhidDevice,
};

/// The kernel keeps at most 31 unread packets of a browser for the bridge and drops the rest, so
/// the bridge looks for a packet this often.
const WAIT_FOR_PACKET: Duration = Duration::from_millis(1);

/// The kernel keeps at most 63 unread packets of the bridge for a browser and drops the rest, so
/// the bridge waits this long after each packet that it writes.
const PAUSE_AFTER_PACKET: Duration = Duration::from_millis(1);

/// The CTAP status that the bridge gives to a browser when the server gives no CTAP response.
const CTAP1_ERR_OTHER: u8 = 0x7F;

/// The CTAP status that the bridge gives to a browser that cancels a request with no answer.
const CTAP2_ERR_KEEPALIVE_CANCEL: u8 = 0x2D;

/// The status of a CTAPHID keepalive packet that says the security key works on the request.
const KEEPALIVE_PROCESSING: u8 = 0x01;

/// The status of a CTAPHID keepalive packet that says the security key waits for user presence.
const KEEPALIVE_UP_NEEDED: u8 = 0x02;

/// A security key with no answer yet sends a keepalive packet this often. Chromium drops a
/// security key that writes no packet for 20 seconds.
const KEEPALIVE_EVERY: Duration = Duration::from_millis(100);

/// The HID device that the computer sees as a security key.
pub trait Device {
    /// Reads the next packet of the browser, or `None` when there is none now.
    fn read(&mut self) -> Result<Option<[u8; 64]>>;

    /// Writes one packet to the browser.
    fn write(&mut self, packet: &[u8; 64]) -> Result<()>;
}

impl Device for UhidDevice {
    fn read(&mut self) -> Result<Option<[u8; 64]>> {
        let mut packet = [0u8; 64];
        let length = self.read_packet(&mut packet)?;

        Ok(length.map(|_| packet))
    }

    fn write(&mut self, packet: &[u8; 64]) -> Result<()> {
        self.write_packet(packet)
    }
}

/// The name of the device of a vault: `kessl` for the vault `default`, and `kessl (<vault>)` for
/// every other vault, so a browser can tell two security keys apart.
pub fn device_name(vault: &str) -> String {
    if vault == "default" {
        return "kessl".to_owned();
    }

    format!("kessl ({vault})")
}

/// Makes the device of a vault on `/dev/uhid`, with the name that [`device_name`] gives.
pub fn make_device(vault: &str) -> Result<UhidDevice> {
    UhidDevice::create_fido_device_with_ids(Some(&device_name(vault)), None, None, None)
}

/// The server as the bridge holds it: its address and the client token.
pub struct Server {
    address: Address,
    config: ureq::config::Config,
    url: String,
    authorization: String,
}

/// What a call to the server gives: the CTAP response, or `None` when the server answers `202`
/// and the bridge stays silent.
type Answer = std::result::Result<Option<Vec<u8>>, ureq::Error>;

/// One call to the server. It runs on a thread of its own, so the bridge reads the packets of
/// the browser while the server works.
struct Call {
    /// The agent of this call alone, so its shutdown ends no other call.
    agent: ureq::Agent,
    answer: Receiver<Answer>,
}

impl Server {
    /// A call that takes longer than `timeout` counts as no answer.
    pub fn new(address: &Address, client_token: &str, timeout: Duration) -> Self {
        // Without `proxy(None)`, `ureq` takes a proxy from the environment, and that proxy gets
        // the client token and every CTAP request in plain text.
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .proxy(None)
            .build();

        Self {
            address: address.clone(),
            config,
            url: address.url("/v1/ctap"),
            authorization: format!("Bearer {client_token}"),
        }
    }

    /// Starts the call for one CTAP request.
    fn call(&self, request: &[u8]) -> Call {
        let agent = self.address.agent(self.config.clone());
        let (give, answer) = mpsc::channel();

        let sender = agent.clone();
        let url = self.url.clone();
        let authorization = self.authorization.clone();
        let request = request.to_vec();
        thread::spawn(move || {
            // The bridge takes no answer of a call that it ended.
            let _ = give.send(ctap(&sender, &url, &authorization, &request));
        });

        Call { agent, answer }
    }
}

impl Call {
    /// Closes the connection of the call, so the server sees that nobody waits for its answer.
    fn end(self) {
        self.agent.shutdown();
    }
}

/// Sends one CTAP request, and returns the CTAP response of the server. It gives `None` when
/// the server answers `202`: the bridge stays silent.
fn ctap(agent: &ureq::Agent, url: &str, authorization: &str, request: &[u8]) -> Answer {
    let mut answer = agent
        .post(url)
        .header("Authorization", authorization)
        .content_type("application/octet-stream")
        .send(request)?;
    if answer.status() == 202 {
        return Ok(None);
    }
    if answer.status() != 200 {
        return Err(ureq::Error::StatusCode(answer.status().as_u16()));
    }

    answer.body_mut().read_to_vec().map(Some)
}

/// What the CTAPHID handler gives each `CBOR` message to: it starts the call to the server, and
/// the loop of [`run`] takes the call and gives the answer when the call ends.
struct Calls {
    server: Server,
    started: Option<Call>,
}

impl CommandHandler for Calls {
    fn handle_command(&mut self, cmd: Cmd, data: &[u8]) -> Result<Vec<u8>> {
        if cmd != Cmd::Cbor {
            return Err(Error::InvalidCommand);
        }

        self.started = Some(self.server.call(data));

        Ok(Vec::new())
    }
}

/// A channel whose request has no answer yet. With a call, the server works on the request.
/// With no call, the channel is silent.
struct Waiting {
    call: Option<Call>,
    next_keepalive: Instant,
}

/// Runs the bridge on a device. It returns only when the device fails.
///
/// While a call to the server runs, the bridge sends a keepalive packet with the status
/// "processing" on the channel of the request every 100 milliseconds, and every other packet
/// runs as usual. A CTAPHID cancel on that channel ends the call.
///
/// When the server answers `202`, the bridge writes no answer, and the channel is silent: the
/// keepalive packets go on with the status "user presence needed". Only a CTAPHID cancel on that
/// channel ends the silence. Each cancel gets the CTAP status `KeepaliveCancel` as the answer.
pub fn run(mut device: impl Device, server: Server) -> Result<Infallible> {
    let calls = Calls {
        server,
        started: None,
    };
    let mut ctaphid = CtapHidHandler::new(calls);
    let mut waiting_channels: HashMap<u32, Waiting> = HashMap::new();

    loop {
        answer_ended_calls(&mut device, &mut waiting_channels)?;
        keep_alive(&mut device, &mut waiting_channels)?;

        let Some(bytes) = device.read()? else {
            thread::sleep(WAIT_FOR_PACKET);
            continue;
        };

        let packet = Packet::from_bytes(bytes);
        let channel = packet.cid();

        if packet.cmd() == Some(Cmd::Cancel)
            && let Some(waiting) = waiting_channels.remove(&channel)
        {
            if let Some(call) = waiting.call {
                call.end();
            }

            let canceled = Message::new(channel, Cmd::Cbor, vec![CTAP2_ERR_KEEPALIVE_CANCEL], None);
            write(&mut device, &canceled.to_packets()?)?;
            continue;
        }

        let answer = ctaphid
            .process_packet(packet)
            .unwrap_or_else(|_| vec![Packet::new_error(channel, ErrorCode::Other)]);

        let Some(call) = ctaphid.command_handler_mut().started.take() else {
            write(&mut device, &answer)?;
            continue;
        };

        let waiting = Waiting {
            call: Some(call),
            next_keepalive: Instant::now() + KEEPALIVE_EVERY,
        };
        let replaced = waiting_channels.insert(channel, waiting);
        if let Some(call) = replaced.and_then(|replaced| replaced.call) {
            call.end();
        }
    }
}

/// Gives the browser the answer of each call that ended. A call that ended with `202` leaves
/// its channel silent.
fn answer_ended_calls(
    device: &mut impl Device,
    waiting_channels: &mut HashMap<u32, Waiting>,
) -> Result<()> {
    let mut answers = Vec::new();
    for (channel, waiting) in waiting_channels.iter_mut() {
        let Some(call) = &waiting.call else {
            continue;
        };

        let response = match call.answer.try_recv() {
            Err(TryRecvError::Empty) => continue,
            Ok(Ok(Some(response))) => response,
            Ok(Ok(None)) => {
                waiting.call = None;
                waiting.next_keepalive = Instant::now();
                continue;
            }
            Ok(Err(error)) => {
                eprintln!("kessl-bridge: no CTAP response from the server: {error}");
                vec![CTAP1_ERR_OTHER]
            }
            Err(TryRecvError::Disconnected) => vec![CTAP1_ERR_OTHER],
        };
        answers.push((*channel, response));
    }

    for (channel, response) in answers {
        waiting_channels.remove(&channel);

        let packets = Message::new(channel, Cmd::Cbor, response, None)
            .to_packets()
            .unwrap_or_else(|_| vec![Packet::new_error(channel, ErrorCode::Other)]);
        write(device, &packets)?;
    }

    Ok(())
}

/// Writes a keepalive packet on each waiting channel whose time has come.
fn keep_alive(
    device: &mut impl Device,
    waiting_channels: &mut HashMap<u32, Waiting>,
) -> Result<()> {
    for (channel, waiting) in waiting_channels {
        if Instant::now() < waiting.next_keepalive {
            continue;
        }

        let status = match waiting.call {
            Some(_) => KEEPALIVE_PROCESSING,
            None => KEEPALIVE_UP_NEEDED,
        };
        let keepalive = Message::new(*channel, Cmd::Keepalive, vec![status], None);
        write(device, &keepalive.to_packets()?)?;
        waiting.next_keepalive = Instant::now() + KEEPALIVE_EVERY;
    }

    Ok(())
}

/// Writes the packets of one message, with the pause after each one.
fn write(device: &mut impl Device, packets: &[Packet]) -> Result<()> {
    for packet in packets {
        device.write(packet.as_bytes())?;
        thread::sleep(PAUSE_AFTER_PACKET);
    }

    Ok(())
}
