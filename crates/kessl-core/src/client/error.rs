//! What can go wrong when a client finds its server, picks its client token, pairs, or asks the
//! server.

use std::path::PathBuf;

use crate::settings::Program;

/// What can go wrong when a client finds its server, picks its client token, pairs, reads and
/// writes its pairing, or sends a request.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The text quotes no part of the URL, because the URL holds the pairing code.
    #[error(
        "the text is no pairing URL: a pairing URL is the address of the server, then `#` and the pairing code"
    )]
    Url,

    /// The settings give no address of the server, such as on a machine with no runtime folder.
    #[error(transparent)]
    NoAddress(crate::settings::Error),

    #[error("cannot read the client token{} in {file}: {reason}", of_the_bridge(.program))]
    TokenFile {
        program: Program,
        file: String,
        reason: String,
    },

    /// A client that reaches its server over the network pairs with a pairing URL.
    #[error(
        "{} is not paired with the server at {address}: `{}` pairs it",
        who(.program),
        pair_command(.program)
    )]
    NotPaired { program: Program, address: String },

    #[error("cannot reach the server at {address}: {reason}")]
    NotReachable { address: String, reason: String },

    /// The server answered with an error of its HTTP API.
    #[error("{message}")]
    Refused {
        status: u16,
        code: String,
        message: String,
    },

    /// The text quotes no part of the answer, because an answer can hold a secret.
    #[error("the answer of the server at {address} is not what the HTTP API gives")]
    Answer { address: String },

    #[error("HOME is not set, so the client has no folder for its pairing")]
    NoHome,

    #[error("the pairing in {} cannot be used: {reason}", path.display())]
    File { path: PathBuf, reason: String },
}

fn of_the_bridge(program: &Program) -> &'static str {
    match program {
        Program::Bridge => " of the bridge",
        Program::Client | Program::Server => "",
    }
}

fn who(program: &Program) -> &'static str {
    match program {
        Program::Bridge => "the bridge",
        Program::Client | Program::Server => "this client",
    }
}

fn pair_command(program: &Program) -> &'static str {
    match program {
        Program::Bridge => "kessl bridge pair <url>",
        Program::Client | Program::Server => "kessl pair <url>",
    }
}
