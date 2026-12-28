//! This process's memory, for the measurements.

/// Bytes.
#[derive(Clone, Copy, Debug, Default)]
pub struct Mem {
    pub working_set: u64,
    pub peak_working_set: u64,
    /// Private (committed) bytes.
    pub private: u64,
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub fn current() -> Option<Mem> {
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    // SAFETY: all-zero is a valid PROCESS_MEMORY_COUNTERS_EX.
    let mut c: PROCESS_MEMORY_COUNTERS_EX = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
    c.cb = size;
    // SAFETY: the pseudo-handle of this process is always valid, and `c` is a
    // writable PROCESS_MEMORY_COUNTERS_EX of `size` bytes, which the API accepts
    // through its PROCESS_MEMORY_COUNTERS pointer.
    let ok = unsafe {
        GetProcessMemoryInfo(
            GetCurrentProcess(),
            (&mut c as *mut PROCESS_MEMORY_COUNTERS_EX).cast::<PROCESS_MEMORY_COUNTERS>(),
            size,
        )
    };
    (ok != 0).then_some(Mem {
        working_set: c.WorkingSetSize as u64,
        peak_working_set: c.PeakWorkingSetSize as u64,
        private: c.PrivateUsage as u64,
    })
}

#[cfg(not(windows))]
pub fn current() -> Option<Mem> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let kb = |key: &str| -> u64 {
        status
            .lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            * 1024
    };
    Some(Mem {
        working_set: kb("VmRSS:"),
        peak_working_set: kb("VmHWM:"),
        private: kb("RssAnon:"),
    })
}
