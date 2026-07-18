//! The Hydra multi-core scheduler: a per-core work-stealing runtime with a learned
//! balancer (the balancer lands in Stage 3). Each core runs [`runtime::run`], draining its
//! own [`deque`], stealing from peers, and pulling the shared [`injector`].

pub mod deque;
pub mod injector;
pub mod policy;
pub mod runtime;
pub mod task;
pub mod thread;
pub mod wait_group;
