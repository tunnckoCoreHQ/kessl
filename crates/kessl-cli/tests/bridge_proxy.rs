//! The bridge on a machine with a proxy in the environment. The test sets variables of the
//! environment, so it has a file of its own, and so a process of its own.
#![cfg(all(feature = "bridge", target_os = "linux"))]

use std::env;
use std::net::TcpListener;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread;
use std::time::Duration;

use kessl_cli::bridge::{self, Device, Server};
use kessl_core::client::Address;
use soft_fido2_transport::{Cmd, Error, Message, Packet, Result};

/// A device in memory: the test gives it the packets of the browser, and it gives the test the
/// packets of the bridge.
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

#[test]
fn a_proxy_of_the_environment_gets_no_request_of_the_bridge() {
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_address = format!("http://{}", proxy.local_addr().unwrap());
    // SAFETY: this is the only test of the process, and it has started no thread yet.
    unsafe {
        for variable in ["ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY"] {
            env::set_var(variable, &proxy_address);
        }
        env::remove_var("NO_PROXY");
        env::remove_var("no_proxy");
    }

    let fake_server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let address = Address::Url(format!("http://{}", fake_server.server_addr()));
    thread::spawn(move || {
        for request in fake_server.incoming_requests() {
            let response = tiny_http::Response::from_data([0x00]);
            request.respond(response).unwrap();
        }
    });

    let (to_bridge, from_browser) = mpsc::channel();
    let (to_browser, from_bridge) = mpsc::channel();
    let device = DeviceInMemory {
        from_browser,
        to_browser,
    };
    let server = Server::new(&address, "the-bridge-token", Duration::from_secs(2));
    thread::spawn(move || bridge::run(device, server));

    let request = Message::new(0x0102_0304, Cmd::Cbor, vec![0x04], None);
    to_bridge
        .send(*request.to_packets().unwrap()[0].as_bytes())
        .unwrap();
    let packet = from_bridge.recv_timeout(Duration::from_secs(5)).unwrap();
    let answer = Message::from_packets(&[Packet::from_bytes(packet)], None).unwrap();

    assert_eq!(answer.cmd, Cmd::Cbor);
    assert_eq!(answer.data, [0x00]);
    proxy.set_nonblocking(true).unwrap();
    assert!(proxy.accept().is_err(), "the proxy got a request");
}
