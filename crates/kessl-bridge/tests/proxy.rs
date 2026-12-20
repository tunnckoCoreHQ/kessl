//! The bridge on a machine with a proxy in the environment. The test sets variables of the
//! environment, so it has a file of its own, and so a process of its own.

use std::env;
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use kessl_bridge::Server;
use soft_fido2_transport::{Cmd, CommandHandler};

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
    let address = format!("http://{}", fake_server.server_addr());
    thread::spawn(move || {
        for request in fake_server.incoming_requests() {
            let response = tiny_http::Response::from_data([0x00]);
            request.respond(response).unwrap();
        }
    });

    let mut server = Server::new(&address, "the-bridge-token", Duration::from_secs(2));
    let answer = server.handle_command(Cmd::Cbor, &[0x04]).unwrap();

    assert_eq!(answer, [0x00]);
    proxy.set_nonblocking(true).unwrap();
    assert!(proxy.accept().is_err(), "the proxy got a request");
}
