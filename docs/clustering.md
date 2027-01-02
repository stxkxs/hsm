# Clustering

`hsm-server` can't form a cluster. It doesn't start if one of these variables asks for one: `HSM_CLUSTER_ENABLED`, `HSM_CLUSTER_NODE_ID`, `HSM_CLUSTER_BIND_ADDR`, `HSM_CLUSTER_PEERS`. With `HSM_CLUSTER_ENABLED=false`, it starts without one.

Run one server. Several servers don't exchange their keys, sessions and audit logs, so a client doesn't find its key if it reaches another server. [`deploy/kubernetes`](../deploy/kubernetes) starts one server that keeps its keys on a volume and has them again after a restart.

## The crate `hsm-cluster`

`crates/cluster` has parts for a cluster that works with Raft:

- the state of a node, with its log and its votes
- a list of the nodes, with the number that makes a majority
- a check that no message is signed twice with the same key
- the encryption of messages between the nodes, with AES-256-GCM

It can't copy keys to another node or replace a failed one, because the nodes don't send each other any messages. No program uses this crate.
