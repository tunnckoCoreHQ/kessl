//! The HTTP of a client over a Unix socket, against a fake server on that socket.

use std::io::Read;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use kessl_core::client::Address;

const SERVER_TIMEOUT: Duration = Duration::from_secs(5);

fn agent(address: &Address, timeout: Duration) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .build();

    address.agent(config)
}

/// Starts a fake server on a socket. It answers each request with `201` and with the method, the
/// path, the token, and the body that it got.
fn fake_server(socket: &Path) {
    let server = tiny_http::Server::http_unix(socket).unwrap();

    thread::spawn(move || {
        for mut request in server.incoming_requests() {
            let mut body = String::new();
            request.as_reader().read_to_string(&mut body).unwrap();
            let authorization = request
                .headers()
                .iter()
                .find(|header| header.field.equiv("Authorization"))
                .map(|header| header.value.to_string())
                .unwrap_or_default();
            let got = format!(
                "{} {} {authorization} {body}",
                request.method(),
                request.url()
            );

            let response = tiny_http::Response::from_string(got).with_status_code(201);
            request.respond(response).unwrap();
        }
    });
}

#[test]
fn each_request_reaches_the_server_on_the_socket_with_its_path_token_and_body() {
    let folder = tempfile::tempdir().unwrap();
    let socket = folder.path().join("vault.sock");
    fake_server(&socket);
    let address = Address::Socket(socket);
    let agent = agent(&address, SERVER_TIMEOUT);

    let mut status = agent
        .get(address.url("/v1/status"))
        .header("Authorization", "Bearer a-token")
        .call()
        .unwrap();
    assert_eq!(status.status(), 201);
    assert_eq!(
        status.body_mut().read_to_string().unwrap(),
        "GET /v1/status Bearer a-token "
    );

    // A body that is longer than the buffers of `ureq` goes out and comes back in several parts.
    let long_body = "0123456789".repeat(100_000);
    let mut echoed = agent
        .post(address.url("/v1/ctap"))
        .send(&long_body)
        .unwrap();
    assert_eq!(
        echoed.body_mut().read_to_string().unwrap(),
        format!("POST /v1/ctap  {long_body}")
    );
}

#[test]
fn a_server_that_does_not_answer_ends_the_request_at_the_timeout() {
    let folder = tempfile::tempdir().unwrap();
    let socket = folder.path().join("vault.sock");
    let _listens_and_accepts_nothing = UnixListener::bind(&socket).unwrap();
    let address = Address::Socket(socket);
    let agent = agent(&address, Duration::from_millis(200));

    let start = Instant::now();
    let answer = agent.get(address.url("/v1/status")).call();

    assert!(matches!(answer, Err(ureq::Error::Timeout(_))), "{answer:?}");
    assert!(start.elapsed() < SERVER_TIMEOUT, "{:?}", start.elapsed());
}

#[test]
fn a_socket_with_no_server_refuses_the_request() {
    let folder = tempfile::tempdir().unwrap();
    let socket = folder.path().join("vault.sock");
    let address = Address::Socket(socket.clone());
    let agent = agent(&address, SERVER_TIMEOUT);

    let no_socket = agent.get(address.url("/v1/status")).call();
    assert!(
        matches!(no_socket, Err(ureq::Error::Io(_))),
        "{no_socket:?}"
    );

    // A server that stopped leaves the file of its socket.
    drop(UnixListener::bind(&socket).unwrap());
    assert!(socket.exists());
    let stopped = agent.get(address.url("/v1/status")).call();
    assert!(matches!(stopped, Err(ureq::Error::Io(_))), "{stopped:?}");
}

#[test]
fn a_shutdown_of_the_agent_closes_the_connection_of_a_request_that_waits() {
    let folder = tempfile::tempdir().unwrap();
    let socket = folder.path().join("vault.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let (got_request, when_got_request) = mpsc::channel();
    let (closed, when_closed) = mpsc::channel();
    thread::spawn(move || {
        let (mut connection, _) = listener.accept().unwrap();
        let mut request = [0u8; 1024];
        let _ = connection.read(&mut request);
        got_request.send(()).unwrap();
        // A read gives no byte when the other side closed the connection.
        while connection.read(&mut request).is_ok_and(|read| read > 0) {}

        let _ = closed.send(());
    });
    let address = Address::Socket(socket);
    let agent = agent(&address, Duration::from_secs(60));

    let waits = agent.clone();
    let url = address.url("/v1/ctap");
    thread::spawn(move || waits.post(url).send("a request"));
    when_got_request.recv_timeout(SERVER_TIMEOUT).unwrap();
    agent.shutdown();

    when_closed
        .recv_timeout(SERVER_TIMEOUT)
        .expect("the connection stays open after the shutdown");
}
