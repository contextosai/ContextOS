//! Protocol adapters for the ContextOS Tool Gateway.
//!
//! Adapters translate a governed [`contextos_gateway::AdapterCall`] into a provider
//! request and report what is *known* about the effect. They never decide whether an
//! effect is allowed; the gateway has already done so before an adapter runs.

pub mod archive;
pub mod archive_store;
pub mod archive_trim;
pub mod endpoints;
pub mod http;
pub mod http_routes;
pub mod mcp;
pub mod mcp_process;
pub mod mcp_reads;
pub mod mcp_session;
pub mod oauth;
pub mod remote;
pub mod tls;
pub mod transport;

pub use endpoints::Endpoints;
pub use http::HttpAdapter;
pub use mcp::{McpAdapter, ResultProjection};
pub use oauth::{OAuthClientCredentials, TokenExchange};
pub use remote::{RemoteApprovals, RemoteAuthority, RemoteConstraints, RemoteFacts, RemoteIdempotency};
pub use transport::{Credential, CredentialBroker, EndpointError, NoCredentials, TransportPolicy};
