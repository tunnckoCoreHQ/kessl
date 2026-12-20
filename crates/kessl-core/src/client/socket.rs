//! The HTTP of `ureq` over a Unix socket. `ureq` has no such transport of its own.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Weak};

use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, ShutdownHandle, Transport,
};
use ureq::{Agent, Error};

// @lat: [[architecture#Contracts#A client and the address of a server]]
/// An agent that sends every request over one socket, whatever host the URL names.
pub(crate) fn agent(config: Config, socket: PathBuf) -> Agent {
    Agent::with_parts(config, SocketConnector(socket), NoResolver)
}

#[derive(Debug)]
struct SocketConnector(PathBuf);

impl<In: Transport> Connector<In> for SocketConnector {
    type Out = SocketTransport;

    fn connect(
        &self,
        details: &ConnectionDetails,
        _chained: Option<In>,
    ) -> Result<Option<Self::Out>, Error> {
        let config = details.config;
        let transport = SocketTransport {
            stream: Arc::new(Stream(UnixStream::connect(&self.0)?)),
            buffers: LazyBuffers::new(config.input_buffer_size(), config.output_buffer_size()),
        };
        (details.register_shutdown)(Arc::downgrade(&transport.stream) as Weak<dyn ShutdownHandle>)?;

        Ok(Some(transport))
    }
}

/// The connection of one request. `Agent::shutdown` closes it, also while a read waits on it.
#[derive(Debug)]
struct Stream(UnixStream);

impl ShutdownHandle for Stream {
    fn shutdown(&self) {
        // An error means that the connection is closed already.
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

/// `ureq` resolves the host of a URL before it connects. A socket has no host, so this gives one
/// address that the connector does not read, and it asks no name server.
#[derive(Debug)]
struct NoResolver;

impl Resolver for NoResolver {
    fn resolve(&self, _: &Uri, _: &Config, _: NextTimeout) -> Result<ResolvedSocketAddrs, Error> {
        let mut addresses = self.empty();
        addresses.push(SocketAddr::from(([127, 0, 0, 1], 0)));

        Ok(addresses)
    }
}

#[derive(Debug)]
struct SocketTransport {
    stream: Arc<Stream>,
    buffers: LazyBuffers,
}

impl Transport for SocketTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), Error> {
        let timeout = timeout.for_write();
        self.stream
            .0
            .set_write_timeout(timeout.not_zero().map(|after| *after))?;

        let output = &self.buffers.output()[..amount];

        (&self.stream.0)
            .write_all(output)
            .map_err(|error| timeout_or_io(error, timeout))
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
        let timeout = timeout.for_read();
        self.stream
            .0
            .set_read_timeout(timeout.not_zero().map(|after| *after))?;

        let input = self.buffers.input_append_buf();
        let amount = (&self.stream.0)
            .read(input)
            .map_err(|error| timeout_or_io(error, timeout))?;
        self.buffers.input_appended(amount);

        Ok(amount > 0)
    }

    /// `ureq` uses a connection again only while this is true. Each request connects again, so no
    /// request goes to the connection of a server that stopped.
    fn is_open(&mut self) -> bool {
        false
    }
}

/// The error of a read or of a write. The kernel gives `WouldBlock` when the timeout of a socket
/// ends.
fn timeout_or_io(error: io::Error, timeout: NextTimeout) -> Error {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Error::Timeout(timeout.reason),
        _ => Error::Io(error),
    }
}
