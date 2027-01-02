#![deny(unsafe_code)]
//! HSM Cluster Module
//!
//! Parts for a cluster of HSM servers that use Raft consensus.
//!
//! `hsm-server` doesn't use this crate, and can't form a cluster. The nodes don't send each
//! other any messages, so they can't copy keys or replace a failed node.
//!
//! # Goal
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────┐
//! │                    Load Balancer                            │
//! │                  (health-aware routing)                     │
//! └─────────────────┬───────────────────┬──────────────────────┘
//!                   │                   │
//!          ┌────────▼────────┐ ┌────────▼────────┐
//!          │   HSM Node 1    │ │   HSM Node 2    │  ...
//!          │   (Leader)      │ │   (Follower)    │
//!          │                 │ │                 │
//!          │  ┌───────────┐  │ │  ┌───────────┐  │
//!          │  │ Key Store │◄─┼─┼──│ Key Store │  │
//!          │  └───────────┘  │ │  └───────────┘  │
//!          │        │        │ │        ▲        │
//!          │        ▼        │ │        │        │
//!          │  ┌───────────┐  │ │  ┌───────────┐  │
//!          │  │  Raft Log │──┼─┼─►│  Raft Log │  │
//!          │  └───────────┘  │ │  └───────────┘  │
//!          └─────────────────┘ └─────────────────┘
//! ```
//!
//! A cluster needs:
//!
//! - Raft-based consensus for leader election and log replication
//! - Key replication across nodes
//! - Session replication for failover without re-authentication
//! - Anti-double-signing protection in cluster mode
//! - Automatic failover with <5 second recovery

pub mod config;
pub mod consensus;
pub mod error;
pub mod membership;
pub mod node;
pub mod replication;
pub mod routing;
pub mod transport;

pub use config::{ClusterConfig, NodeId, RaftConfig, ReplicationConfig};
pub use error::{ClusterError, Result};
pub use node::{ClusterNode, ClusterState};

/// Version information
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
