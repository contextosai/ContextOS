//! The endpoint service: one long-running process that holds the policy, runs the
//! recovery sweep on a timer and answers the agent's hooks over a local socket.
//!
//! - [`wire`]: the versioned request and response schemas and their framing.
//! - [`config`]: the policy's `[service]` section (who may call which verb).
//! - [`server`]: the decisions behind each verb, independent of the transport.
//! - [`net`]: the Unix socket, peer credentials, limits and the timer.
//! - [`client`]: what a hook runs: checks the socket before trusting it.
//!
//! The service decides with the same code as the in-process hook
//! ([`crate::hook::claude_code`]); only where the policy is loaded and how the
//! agent's environment arrives differ.
//!
//! Peer credentials name the operating-system user on the other end of the socket.
//! They do not prove which agent session, or which person, sent a request: any
//! process of that user can connect. The service uses them to keep users apart and to
//! decide which verbs a user may call, not as evidence of an approval.

pub mod client;
pub mod config;
pub mod net;
pub mod server;
pub mod wire;

#[cfg(test)]
mod tests;

pub use config::ServiceConfig;
