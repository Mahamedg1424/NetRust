//! Shared process-wide Tokio runtime for the engine, Direct L3 Bridge, and
//! Android FFI tasks.
//!
//! One multi-thread runtime owns every in-process async task so TUN packet
//! forwarding and upstream proxy connections cannot deadlock or starve each
//! other on separate worker pools. The privileged Linux sudo worker remains a
//! separate elevated process with its own runtime.

use std::future::Future;
use std::sync::OnceLock;

use tokio::runtime::{Handle, Runtime};

static SHARED: OnceLock<Runtime> = OnceLock::new();

fn runtime() -> &'static Runtime {
    SHARED.get_or_init(|| {
        // Cap glibc arenas before the runtime worker threads are spawned.
        crate::core::memory::tune_process_allocator();
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("netrust-core")
            .max_blocking_threads(8)
            .thread_stack_size(1024 * 1024)
            .enable_all()
            .build()
            .expect("failed to create the shared NetRust runtime")
    })
}

/// Handle to the shared runtime for spawning tasks from any thread.
pub fn handle() -> Handle {
    runtime().handle().clone()
}

/// Spawn one task onto the shared runtime.
pub fn spawn<F>(future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    runtime().spawn(future)
}

/// Run a future to completion on the shared runtime.
///
/// Callers must not invoke this from inside a runtime worker thread; engine
/// and FFI callers use dedicated OS threads for this boundary.
pub fn block_on<F: Future>(future: F) -> F::Output {
    runtime().block_on(future)
}
