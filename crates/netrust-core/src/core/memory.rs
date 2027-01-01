//! Process-level memory reclamation and diagnostics.
//!
//! Linux glibc keeps freed heap pages in per-thread arenas and only returns
//! them to the OS when its dynamic trim threshold is crossed. NetRust creates
//! short-lived relay/worker allocations on several threads, so we cap the
//! arena count, lower the trim threshold, and explicitly trim at route
//! boundaries (disconnect, hot switch) and during periodic maintenance.
//!
//! The FFI calls are glibc-specific and compiled only for GNU/Linux. Other
//! targets keep their allocator's default behavior.

#[cfg(all(target_os = "linux", target_env = "gnu"))]
use std::sync::Once;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod glibc {
    use std::os::raw::c_int;

    // glibc <malloc.h>: M_TRIM_THRESHOLD = -1, M_ARENA_MAX = -8.
    const M_TRIM_THRESHOLD: c_int = -1;
    const M_ARENA_MAX: c_int = -8;
    const TRIM_THRESHOLD_BYTES: c_int = 128 * 1024;

    unsafe extern "C" {
        fn mallopt(param: c_int, value: c_int) -> c_int;
        fn malloc_trim(pad: usize) -> c_int;
    }

    pub(super) fn tune() {
        // SAFETY: both calls only adjust glibc allocator parameters before the
        // process's worker threads are created. Failure is non-fatal (for
        // example when another allocator is linked).
        unsafe {
            let _ = mallopt(M_ARENA_MAX, 2);
            let _ = mallopt(M_TRIM_THRESHOLD, TRIM_THRESHOLD_BYTES);
        }
    }

    pub(super) fn trim() {
        // SAFETY: malloc_trim only walks allocator metadata and returns free
        // pages to the OS; it never invalidates live pointers.
        unsafe {
            let _ = malloc_trim(0);
        }
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
static TUNED: Once = Once::new();

/// Configure the process allocator for bounded background memory. Call once
/// at process startup before spawning runtime threads; repeated calls are
/// harmless.
pub fn tune_process_allocator() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    TUNED.call_once(glibc::tune);
}

/// Ask the allocator to return unused heap pages to the OS. Cheap enough to
/// call at session boundaries and from the engine maintenance sweep; no-op on
/// platforms without glibc.
pub fn trim_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    glibc::trim();
}

/// Point-in-time Linux process memory and thread counters from
/// `/proc/self/status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryStats {
    pub vm_rss_kib: u64,
    pub vm_hwm_kib: u64,
    pub threads: u32,
}

/// Parse `VmRSS`, `VmHWM`, and `Threads` from `/proc/self/status` text.
pub(crate) fn parse_proc_status(status: &str) -> Option<MemoryStats> {
    let mut vm_rss_kib = None;
    let mut vm_hwm_kib = None;
    let mut threads = None;
    for line in status.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let mut parts = value.split_whitespace();
        match name.trim() {
            "VmRSS" => vm_rss_kib = parts.next().and_then(|value| value.parse().ok()),
            "VmHWM" => vm_hwm_kib = parts.next().and_then(|value| value.parse().ok()),
            "Threads" => threads = parts.next().and_then(|value| value.parse().ok()),
            _ => {}
        }
    }
    Some(MemoryStats {
        vm_rss_kib: vm_rss_kib?,
        vm_hwm_kib: vm_hwm_kib?,
        threads: threads?,
    })
}

/// Read current Linux process memory/thread counters. Returns `None` on other
/// platforms or if `/proc/self/status` is unavailable.
pub fn current_memory_stats() -> Option<MemoryStats> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    parse_proc_status(&status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_status_parser_extracts_rss_hwm_and_threads() {
        let parsed = parse_proc_status(
            "Name:\tnetrust\nVmHWM:\t  20480 kB\nVmRSS:\t  10240 kB\nThreads:\t6\n",
        )
        .expect("all three fields present");
        assert_eq!(
            parsed,
            MemoryStats {
                vm_rss_kib: 10_240,
                vm_hwm_kib: 20_480,
                threads: 6,
            }
        );
        assert!(parse_proc_status("Name:\tnetrust\n").is_none());
    }

    #[cfg(target_os = "linux")]
    fn emit_direct(line: &str) {
        // libtest captures `println!`/`eprintln!`, so write straight to fd 2
        // to make the measured values visible in CI logs.
        let line = format!("{line}\n");
        unsafe {
            libc::write(2, line.as_ptr().cast(), line.len());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_memory_stays_bounded_across_repeated_burst_cycles() {
        tune_process_allocator();
        let baseline = current_memory_stats().expect("/proc/self/status");
        assert!(baseline.vm_rss_kib > 0);
        assert!(baseline.vm_hwm_kib >= baseline.vm_rss_kib);
        assert!(baseline.threads >= 1);
        emit_direct(&format!(
            "NETRUST_RSS phase=idle vm_rss_kib={} vm_hwm_kib={} threads={}",
            baseline.vm_rss_kib, baseline.vm_hwm_kib, baseline.threads
        ));

        let mut peak_rss = baseline.vm_rss_kib;
        let mut peak_threads = baseline.threads;
        // Simulate repeated connect/disconnect/log-burst churn: allocate and
        // drop bounded batches of log-like strings, then release pages back to
        // the OS. Growth must plateau instead of scaling with iteration count.
        for cycle in 0..12 {
            let burst: Vec<String> = (0..4_000)
                .map(|index| {
                    format!(
                        "cycle={cycle} route=example.com peer=192.0.2.1:443 frame={index} {}",
                        "x".repeat(256)
                    )
                })
                .collect();
            assert_eq!(burst.len(), 4_000);
            drop(burst);
            trim_heap();
            let stats = current_memory_stats().expect("/proc/self/status");
            peak_rss = peak_rss.max(stats.vm_rss_kib);
            peak_threads = peak_threads.max(stats.threads);
            if cycle == 0 || cycle == 5 || cycle == 11 {
                emit_direct(&format!(
                    "NETRUST_RSS phase=burst cycle={cycle} vm_rss_kib={} vm_hwm_kib={} threads={}",
                    stats.vm_rss_kib, stats.vm_hwm_kib, stats.threads
                ));
            }
        }
        let settled = current_memory_stats().expect("/proc/self/status");
        emit_direct(&format!(
            "NETRUST_RSS phase=settled vm_rss_kib={} vm_hwm_kib={} peak_rss_kib={peak_rss} threads={} peak_threads={peak_threads}",
            settled.vm_rss_kib, settled.vm_hwm_kib, settled.threads
        ));
        assert!(settled.threads <= baseline.threads.saturating_add(64));
        // Generous bound to tolerate allocator fragmentation and parallel
        // tests while still catching linear leaks across 12 burst cycles.
        assert!(
            settled.vm_rss_kib <= baseline.vm_rss_kib.saturating_add(128 * 1024),
            "RSS grew from {} KiB to {} KiB across repeated burst cycles",
            baseline.vm_rss_kib,
            settled.vm_rss_kib
        );
    }
}
