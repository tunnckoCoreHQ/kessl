//! The bridge of kessl: the client that the computer sees as a security key.
//!
//! It passes each CTAPHID `CBOR` message of a browser to a server and returns the answer. It holds
//! no key and has no passkey logic.

use std::convert::Infallible;
use std::thread;
use std::time::Duration;

use soft_fido2_transport::ctaphid::ErrorCode;
use soft_fido2_transport::{
    Cmd, CommandHandler, CtapHidHandler, Error, Packet, Result, UhidDevice,
};

/// The kernel keeps at most 31 unread packets of a browser for the bridge and drops the rest, so
/// the bridge looks for a packet this often.
const WAIT_FOR_PACKET: Duration = Duration::from_millis(1);

/// The kernel keeps at most 63 unread packets of the bridge for a browser and drops the rest, so
/// the bridge waits this long after each packet that it writes.
const PAUSE_AFTER_PACKET: Duration = Duration::from_millis(1);

/// The CTAP status that the bridge gives to a browser when the server gives no CTAP response.
const CTAP1_ERR_OTHER: u8 = 0x7F;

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
    agent: ureq::Agent,
    url: String,
    authorization: String,
}

impl Server {
    /// A request that takes longer than `timeout` counts as no answer.
    pub fn new(address: &str, client_token: &str, timeout: Duration) -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .build();

        Self {
            agent: config.into(),
            url: format!("{address}/v1/ctap"),
            authorization: format!("Bearer {client_token}"),
        }
    }

    /// Sends one CTAP request, and returns the CTAP response of the server.
    fn ctap(&self, request: &[u8]) -> std::result::Result<Vec<u8>, ureq::Error> {
        let mut answer = self
            .agent
            .post(&self.url)
            .header("Authorization", &self.authorization)
            .content_type("application/octet-stream")
            .send(request)?;
        if answer.status() != 200 {
            return Err(ureq::Error::StatusCode(answer.status().as_u16()));
        }

        answer.body_mut().read_to_vec()
    }
}

impl CommandHandler for Server {
    fn handle_command(&mut self, cmd: Cmd, data: &[u8]) -> Result<Vec<u8>> {
        if cmd != Cmd::Cbor {
            return Err(Error::InvalidCommand);
        }

        match self.ctap(data) {
            Ok(response) => Ok(response),
            Err(error) => {
                eprintln!("kessl-bridge: no CTAP response from the server: {error}");
                Ok(vec![CTAP1_ERR_OTHER])
            }
        }
    }
}

/// Runs the bridge on a device. It returns only when the device fails.
pub fn run(mut device: impl Device, server: Server) -> Result<Infallible> {
    let mut ctaphid = CtapHidHandler::new(server);

    loop {
        let Some(bytes) = device.read()? else {
            thread::sleep(WAIT_FOR_PACKET);
            continue;
        };

        let packet = Packet::from_bytes(bytes);
        let channel = packet.cid();
        let answer = ctaphid
            .process_packet(packet)
            .unwrap_or_else(|_| vec![Packet::new_error(channel, ErrorCode::Other)]);

        for packet in &answer {
            device.write(packet.as_bytes())?;
            thread::sleep(PAUSE_AFTER_PACKET);
        }
    }
}
