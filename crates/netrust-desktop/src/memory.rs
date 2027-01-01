//! OS memory reclamation for the desktop shell.
//!
//! The engine keeps its working set small, but Windows retains freed pages in
//! the process working set until pressure or an explicit trim. Hiding to the
//! tray is the natural point to hand those pages back, and a periodic trim
//! keeps a background tunnel from holding UI-era allocations resident.

/// Ask the OS to release resident pages that are no longer referenced.
///
/// On Windows this combines `SetProcessWorkingSetSize(-1, -1)` with
/// `K32EmptyWorkingSet`. Both act on the current process pseudo-handle and
/// only affect residency, never virtual memory contents, so they are safe to
/// call at any point after startup. Other platforms keep their normal reclaim
/// policy and need no equivalent call here.
#[cfg(windows)]
pub fn trim_process_working_set() {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn SetProcessWorkingSetSize(
            process: *mut c_void,
            minimum_working_set_size: usize,
            maximum_working_set_size: usize,
        ) -> i32;
        fn K32EmptyWorkingSet(process: *mut c_void) -> i32;
    }

    // SAFETY: both functions receive the pseudo-handle for this process. The
    // working-set bounds only tell the memory manager which pages may be
    // paged out; they do not invalidate pointers or change the address space.
    unsafe {
        let process = GetCurrentProcess();
        let _ = SetProcessWorkingSetSize(process, usize::MAX, usize::MAX);
        let _ = K32EmptyWorkingSet(process);
    }
}

/// On Linux ask glibc to return idle arena pages at the same hide/connect
/// boundaries; other non-Windows platforms rely on their allocator's policy.
#[cfg(not(windows))]
pub fn trim_process_working_set() {
    // On Linux, egui buffers and channel rings can leave freed pages in glibc
    // arenas. Return them at the same hide/connect boundaries used on Windows.
    crate::core::memory::trim_heap();
}
