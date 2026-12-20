//! The calls to the HTTP API of a server.

use std::time::Duration;

use kessl_client::Address;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::Value;

use crate::failure::{FAILED, Failure, LOCKED, NOT_FOUND, NOT_REACHABLE, WRONG_TOKEN};

/// A locked server asks its owner for the PIN before it answers, so the client waits as long as
/// the bridge does.
const TIMEOUT: Duration = Duration::from_secs(120);

/// What a request sends.
pub enum Send<'a> {
    Get,
    Delete,
    Post(Option<&'a Value>),
    Put(&'a Value),
}

/// A server, as the client reaches it: its address, and the client token or the service key.
pub struct Server {
    agent: ureq::Agent,
    address: Address,
    authorization: String,
}

impl Server {
    pub fn new(address: Address, token: &str) -> Self {
        // Without `proxy(None)`, `ureq` takes a proxy from the environment, and that proxy gets
        // the client token, the PIN, and every secret in plain text.
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(TIMEOUT))
            .http_status_as_error(false)
            .proxy(None)
            .build();

        Self {
            agent: address.agent(config),
            address,
            authorization: format!("Bearer {token}"),
        }
    }

    /// Sends one request and gives the JSON of the answer, or `Null` for an answer with no body.
    pub fn request(&self, send: Send, path: &str) -> Result<Value, Failure> {
        let url = self.address.url(path);
        let json = |body: &Value| body.to_string();

        let answer = match send {
            Send::Get => self.with_token(self.agent.get(&url)).call(),
            Send::Delete => self.with_token(self.agent.delete(&url)).call(),
            Send::Post(None) => self.with_token(self.agent.post(&url)).send_empty(),
            Send::Post(Some(body)) => self
                .with_token(self.agent.post(&url))
                .header("Content-Type", "application/json")
                .send(json(body)),
            Send::Put(body) => self
                .with_token(self.agent.put(&url))
                .header("Content-Type", "application/json")
                .send(json(body)),
        };
        let mut answer = answer.map_err(|error| self.not_reachable(error))?;
        let status = answer.status().as_u16();
        let text = answer
            .body_mut()
            .read_to_string()
            .map_err(|error| self.not_reachable(error))?;
        let body = serde_json::from_str(&text).unwrap_or(Value::Null);

        if (200..300).contains(&status) {
            return Ok(body);
        }

        let exit = match status {
            401 => WRONG_TOKEN,
            404 => NOT_FOUND,
            423 => LOCKED,
            _ => FAILED,
        };
        let code = body["error"].as_str().unwrap_or("failed");
        let message = match body["message"].as_str() {
            Some(message) => message.to_owned(),
            None => format!("the server answered with the status {status}"),
        };

        Err(Failure::new(exit, code, message))
    }

    fn with_token<Body>(&self, request: ureq::RequestBuilder<Body>) -> ureq::RequestBuilder<Body> {
        request.header("Authorization", &self.authorization)
    }

    fn not_reachable(&self, error: ureq::Error) -> Failure {
        let reason = format!("cannot reach the server at {}: {error}", self.address);

        Failure::new(NOT_REACHABLE, "not_reachable", reason)
    }
}

/// One part of a path or of a query, with every other character than a letter or a digit encoded.
pub fn encoded(text: &str) -> String {
    utf8_percent_encode(text, NON_ALPHANUMERIC).to_string()
}
