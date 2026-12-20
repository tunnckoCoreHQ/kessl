//! The bridge of kessl: the client that the computer sees as a security key.
//!
//! It passes each CTAPHID `CBOR` message of a browser to a server and returns the answer. When the
//! server tells it to stay silent, it writes no answer until the browser cancels the request. It
//! holds no key and has no passkey logic.

use std::collections::HashMap;
use std::convert::Infallible;
use std::mem;
use std::thread;
use std::time::{Duration, Instant};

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

/// The status of a CTAPHID keepalive packet that says the security key waits for user presence.
const KEEPALIVE_UP_NEEDED: u8 = 0x02;

/// A security key that waits for user presence sends a keepalive packet this often. Chromium
/// drops a security key that writes no packet for 20 seconds.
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

/// The server as the bridge holds it: its address and the bridge token, and whether its last
/// answer told the bridge to stay silent.
pub struct Server {
    agent: ureq::Agent,
    url: String,
    authorization: String,
    stay_silent: bool,
}

impl Server {
    /// A request that takes longer than `timeout` counts as no answer.
    pub fn new(address: &str, bridge_token: &str, timeout: Duration) -> Self {
        // Without `proxy(None)`, `ureq` takes a proxy from the environment, and that proxy gets
        // the bridge token and every CTAP request in plain text.
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .proxy(None)
            .build();

        Self {
            agent: config.into(),
            url: format!("{address}/v1/ctap"),
            authorization: format!("Bearer {bridge_token}"),
            stay_silent: false,
        }
    }

    /// Sends one CTAP request, and returns the CTAP response of the server. It gives `None` when
    /// the server answers `202`: the bridge stays silent.
    fn ctap(&self, request: &[u8]) -> std::result::Result<Option<Vec<u8>>, ureq::Error> {
        let mut answer = self
            .agent
            .post(&self.url)
            .header("Authorization", &self.authorization)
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
}

impl CommandHandler for Server {
    fn handle_command(&mut self, cmd: Cmd, data: &[u8]) -> Result<Vec<u8>> {
        if cmd != Cmd::Cbor {
            return Err(Error::InvalidCommand);
        }

        match self.ctap(data) {
            Ok(Some(response)) => Ok(response),
            Ok(None) => {
                self.stay_silent = true;

                Ok(Vec::new())
            }
            Err(error) => {
                eprintln!("kessl-bridge: no CTAP response from the server: {error}");
                Ok(vec![CTAP1_ERR_OTHER])
            }
        }
    }
}

/// Runs the bridge on a device. It returns only when the device fails.
///
/// When the server answers `202`, the bridge writes no answer, and the channel of the request is
/// silent: the bridge sends a keepalive packet with the status "user presence needed" on it every
/// 100 milliseconds. Only a CTAPHID cancel on that channel ends the silence, with the CTAP status
/// `KeepaliveCancel` as the answer. Every other packet runs as usual.
pub fn run(mut device: impl Device, server: Server) -> Result<Infallible> {
    let mut ctaphid = CtapHidHandler::new(server);
    let mut silent_channels: HashMap<u32, Instant> = HashMap::new();

    loop {
        let Some(bytes) = device.read()? else {
            keep_alive(&mut device, &mut silent_channels)?;
            thread::sleep(WAIT_FOR_PACKET);
            continue;
        };

        let packet = Packet::from_bytes(bytes);
        let channel = packet.cid();

        if packet.cmd() == Some(Cmd::Cancel) && silent_channels.contains_key(&channel) {
            silent_channels.remove(&channel);

            let canceled = Message::new(channel, Cmd::Cbor, vec![CTAP2_ERR_KEEPALIVE_CANCEL], None);
            write(&mut device, &canceled.to_packets()?)?;
            continue;
        }

        let answer = ctaphid
            .process_packet(packet)
            .unwrap_or_else(|_| vec![Packet::new_error(channel, ErrorCode::Other)]);

        let stays_silent = mem::take(&mut ctaphid.command_handler_mut().stay_silent);
        if stays_silent {
            silent_channels.insert(channel, Instant::now());
            continue;
        }

        write(&mut device, &answer)?;
    }
}

/// Writes a keepalive packet on each silent channel whose time has come. The map holds that time
/// for each silent channel.
fn keep_alive(device: &mut impl Device, silent_channels: &mut HashMap<u32, Instant>) -> Result<()> {
    for (channel, next_keepalive) in silent_channels {
        if Instant::now() < *next_keepalive {
            continue;
        }

        let keepalive = Message::new(*channel, Cmd::Keepalive, vec![KEEPALIVE_UP_NEEDED], None);
        write(device, &keepalive.to_packets()?)?;
        *next_keepalive = Instant::now() + KEEPALIVE_EVERY;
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
