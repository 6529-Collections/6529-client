//! Stop requests from the OS: SIGTERM, SIGINT and SIGHUP on unix; Ctrl-C,
//! Ctrl-Break and console close on Windows. Each becomes a message on the
//! server's stop channel, so the main thread returns normally and the
//! process exits with status 0.
//!
//! Handlers, not a blocked signal mask: a mask is inherited by child
//! processes (the future signer), and on macOS `std::process::Command` does
//! not reset it. A signal already ignored at start (SIGHUP under `nohup`)
//! stays ignored.
//!
//! The only unsafe code in this crate, one block per FFI call, each with its
//! SAFETY comment.
#![allow(unsafe_code)]

pub use imp::install;

#[cfg(unix)]
mod imp {
    use std::io::Read;
    use std::os::fd::IntoRawFd;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::sync::mpsc::Sender;

    /// The write end of the self-pipe; -1 until installed.
    static WAKE_FD: AtomicI32 = AtomicI32::new(-1);

    const SIGNALS: [(libc::c_int, &str); 3] = [
        (libc::SIGTERM, "SIGTERM"),
        (libc::SIGINT, "SIGINT"),
        (libc::SIGHUP, "SIGHUP"),
    ];

    /// This thread's `errno`, which the handler must leave as it found it.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn errno_location() -> *mut libc::c_int {
        // SAFETY: returns this thread's errno slot; no preconditions.
        unsafe { libc::__errno_location() }
    }
    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly"
    ))]
    fn errno_location() -> *mut libc::c_int {
        // SAFETY: as above.
        unsafe { libc::__error() }
    }
    #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
    fn errno_location() -> *mut libc::c_int {
        // SAFETY: as above.
        unsafe { libc::__errno() }
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    fn errno_location() -> *mut libc::c_int {
        std::ptr::null_mut()
    }

    /// The handler: one non-blocking `write(2)` of the signal number, with
    /// `errno` saved and restored around it, nothing else.
    extern "C" fn on_signal(sig: libc::c_int) {
        let fd = WAKE_FD.load(Ordering::Relaxed);
        if fd < 0 {
            return;
        }
        let errno = errno_location();
        // SAFETY: `errno` is null or this thread's errno slot.
        let saved = (!errno.is_null()).then(|| unsafe { *errno });
        let byte = sig as u8;
        // SAFETY: write(2) is async-signal-safe; `byte` is a valid one-byte
        // buffer on this frame, and `fd` is the self-pipe's write end, which
        // is never closed and is non-blocking, so a full pipe cannot hang the
        // handler. Any error is ignored.
        let _ = unsafe { libc::write(fd, (&raw const byte).cast(), 1) };
        if let Some(saved) = saved {
            // SAFETY: as above.
            unsafe { *errno = saved };
        }
    }

    /// Puts back the dispositions this call had replaced.
    fn restore(replaced: &[(libc::c_int, libc::sigaction)]) {
        for (sig, old) in replaced {
            // SAFETY: `old` is the action the kernel returned for `sig`.
            unsafe { libc::sigaction(*sig, old, std::ptr::null_mut()) };
        }
    }

    pub fn install(stop: Sender<String>) -> Result<(), String> {
        // Close-on-exec, so a child never inherits either end.
        let (mut reader, writer) = std::io::pipe().map_err(|e| format!("signal pipe: {e}"))?;
        // The reader runs before any handler exists, so no signal is ever
        // written to a pipe nobody reads.
        std::thread::Builder::new()
            .name("serve-signals".into())
            .spawn(move || {
                let mut b = [0u8; 1];
                loop {
                    match reader.read(&mut b) {
                        Ok(1) => {
                            let name = SIGNALS
                                .iter()
                                .find(|(s, _)| *s as u8 == b[0])
                                .map_or("a signal", |(_, n)| n);
                            let _ = stop.send(format!("{name} received"));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        _ => break,
                    }
                }
            })
            .map_err(|e| format!("signal thread: {e}"))?;
        // Kept open for the life of the process: a handler may run at any time.
        let fd = writer.into_raw_fd();
        // SAFETY: `fd` is an open descriptor this process owns.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        // SAFETY: as above; only O_NONBLOCK is added.
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0 {
            return Err(format!("signal pipe: {}", std::io::Error::last_os_error()));
        }
        WAKE_FD.store(fd, Ordering::SeqCst);
        let mut replaced: Vec<(libc::c_int, libc::sigaction)> = Vec::new();
        for (sig, name) in SIGNALS {
            // SAFETY: an all-zero `sigaction` is a valid value of this plain C
            // struct, used here as an out-parameter.
            let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: a null new action only queries; `old` is writable.
            if unsafe { libc::sigaction(sig, std::ptr::null(), &mut old) } != 0 {
                let e = std::io::Error::last_os_error();
                restore(&replaced);
                return Err(format!("sigaction({name}): {e}"));
            }
            if old.sa_sigaction == libc::SIG_IGN {
                continue;
            }
            // SAFETY: as above, all-zero is valid; every field we rely on is
            // set below.
            let mut new: libc::sigaction = unsafe { std::mem::zeroed() };
            new.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
            new.sa_flags = libc::SA_RESTART;
            // SAFETY: `new.sa_mask` is a valid, writable sigset_t.
            unsafe { libc::sigemptyset(&mut new.sa_mask) };
            // SAFETY: `new` is fully initialised, and its handler only calls
            // write(2) on the self-pipe.
            if unsafe { libc::sigaction(sig, &new, std::ptr::null_mut()) } != 0 {
                let e = std::io::Error::last_os_error();
                restore(&replaced);
                return Err(format!("sigaction({name}): {e}"));
            }
            replaced.push((sig, old));
        }
        Ok(())
    }
}

#[cfg(windows)]
mod imp {
    use std::sync::mpsc::Sender;
    use std::sync::{Mutex, OnceLock};
    use std::time::Duration;
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, SetConsoleCtrlHandler,
    };
    use windows_sys::core::BOOL;

    static STOP: OnceLock<Mutex<Sender<String>>> = OnceLock::new();

    /// Runs on a thread the system starts for each console event, so it may
    /// lock and send.
    unsafe extern "system" fn on_ctrl(kind: u32) -> BOOL {
        let what = match kind {
            CTRL_C_EVENT => "Ctrl-C",
            CTRL_BREAK_EVENT => "Ctrl-Break",
            CTRL_CLOSE_EVENT => "console close",
            _ => "logoff or shutdown",
        };
        if let Some(stop) = STOP.get()
            && let Ok(tx) = stop.lock()
        {
            let _ = tx.send(format!("{what} received"));
        }
        if kind >= CTRL_CLOSE_EVENT {
            // The system ends the process as soon as this returns; give the
            // main thread time to exit by itself first.
            std::thread::sleep(Duration::from_secs(2));
        }
        1
    }

    pub fn install(stop: Sender<String>) -> Result<(), String> {
        STOP.set(Mutex::new(stop))
            .map_err(|_| "the console handler is already installed".to_string())?;
        // SAFETY: `on_ctrl` has the PHANDLER_ROUTINE signature and touches
        // only thread-safe statics; TRUE (1) adds it to the process's list.
        if unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 1) } == 0 {
            return Err(format!(
                "SetConsoleCtrlHandler: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    pub fn install(_stop: std::sync::mpsc::Sender<String>) -> Result<(), String> {
        Ok(())
    }
}
