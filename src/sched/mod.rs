//! The Hydra multi-core scheduler: a per-core work-stealing runtime with a learned
//! balancer. This module tree grows over Stages 2–4; for now it hosts the lock-free
//! work-stealing deque.

pub mod deque;
