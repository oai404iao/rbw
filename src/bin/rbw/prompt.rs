use std::fs::{File, OpenOptions};
use std::io::{self, IsTerminal as _, Read as _, Write as _};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::OpenOptionsExt as _;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{anyhow, bail, Context as _};
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::termios::{self, LocalModes, OptionalActions, Termios};

// Linux's canonical line buffer holds 4095 bytes plus a newline. Keep a
// spare byte to reject a password that the terminal may have truncated.
const MAX_PASSWORD_BYTES: usize = 4094;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Tty,
    Gui,
}

pub fn available(mode: Mode) -> bool {
    match mode {
        Mode::Tty => open_tty().is_ok(),
        Mode::Gui => {
            cfg!(target_os = "linux")
                && ["WAYLAND_DISPLAY", "DISPLAY"].iter().any(|name| {
                    std::env::var_os(name)
                        .is_some_and(|value| !value.is_empty())
                })
        }
    }
}

pub fn read(
    mode: Mode,
    request: &rbw::protocol::Prompt,
    agent: BorrowedFd<'_>,
) -> anyhow::Result<rbw::locked::Password> {
    let error = request.error.as_deref().unwrap_or_default();
    let message = format!("{}\n{error}", request.description);
    match mode {
        Mode::Tty => read_tty(
            &format!("{}\n{}: ", message.trim_end(), request.label),
            true,
            agent,
        ),
        Mode::Gui => gui::password(
            &format!("{} — {}", request.label, message.trim_end()),
            agent,
        ),
    }
}

pub fn confirm(
    mode: Mode,
    description: &str,
    agent: BorrowedFd<'_>,
) -> anyhow::Result<()> {
    match mode {
        Mode::Tty => {
            let answer =
                read_tty(&format!("{description} [y/N] "), false, agent)?;
            if !answer.password().eq_ignore_ascii_case(b"y")
                && !answer.password().eq_ignore_ascii_case(b"yes")
            {
                bail!("confirmation declined");
            }
            Ok(())
        }
        Mode::Gui => gui::confirm(description, agent),
    }
}

fn open_tty() -> anyhow::Result<File> {
    if !io::stdin().is_terminal() {
        bail!("prompt requires an interactive terminal");
    }
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
        .open("/dev/tty")
        .context("prompt requires a controlling terminal")?;
    if termios::tcgetpgrp(&tty)? != rustix::process::getpgrp() {
        bail!("prompt requires the foreground terminal");
    }
    Ok(tty)
}

fn read_tty(
    message: &str,
    secret: bool,
    agent: BorrowedFd<'_>,
) -> anyhow::Result<rbw::locked::Password> {
    let tty = open_tty()?;
    let _signals = CancelSignals::new()?;
    CancelSignals::check_agent(agent)?;
    let settings = termios::tcgetattr(&tty)?;
    if !settings
        .local_modes
        .contains(LocalModes::ICANON | LocalModes::ISIG)
    {
        bail!(
            "prompt requires canonical terminal input with signals enabled"
        );
    }
    let echo = if secret {
        Some(NoEcho::new(&tty, settings)?)
    } else {
        None
    };
    // Do not read from /dev/tty if another job has taken the foreground.
    if termios::tcgetpgrp(&tty)? != rustix::process::getpgrp() {
        bail!("prompt lost the foreground terminal");
    }
    (&tty).write_all(message.as_bytes())?;

    let mut buffer = rbw::locked::Vec::new();
    buffer.zero();
    let result = loop {
        let events = CancelSignals::wait_for(agent, tty.as_fd());
        match events {
            Ok(events) if events.contains(PollFlags::IN) => {}
            Ok(_) => {
                break Err(anyhow!("prompt cancelled: terminal disconnected"))
            }
            Err(error) => break Err(error),
        }
        match (&tty).read(&mut buffer.data_mut()[..MAX_PASSWORD_BYTES + 2]) {
            Ok(length) => {
                break finish_password(buffer, length);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) => {}
            Err(error) if error.raw_os_error() == Some(libc::EIO) => {
                break Err(anyhow!(
                    "prompt cancelled: terminal disconnected"
                ));
            }
            Err(error) => break Err(error.into()),
        }
    };

    drop(echo);
    if secret {
        // Close the prompt line once echo has been restored.
        let _ = (&tty).write_all(b"\n");
    }
    CancelSignals::check_agent(agent)?;
    result
}

fn finish_password(
    mut buffer: rbw::locked::Vec,
    length: usize,
) -> anyhow::Result<rbw::locked::Password> {
    let line = &buffer.data()[..length];
    if let Some(password) = line.strip_suffix(b"\n") {
        if password.len() <= MAX_PASSWORD_BYTES {
            buffer.truncate(password.len());
            return Ok(rbw::locked::Password::new(buffer));
        }
    } else if line.len() <= MAX_PASSWORD_BYTES {
        bail!("prompt cancelled: end of input");
    }
    bail!("prompt input exceeds {MAX_PASSWORD_BYTES} bytes");
}

struct NoEcho<'a> {
    tty: &'a File,
    original: Termios,
}

impl<'a> NoEcho<'a> {
    fn new(tty: &'a File, original: Termios) -> anyhow::Result<Self> {
        let guard = Self { tty, original };
        let mut hidden = guard.original.clone();
        hidden
            .local_modes
            .remove(LocalModes::ECHO | LocalModes::ECHONL);
        set_terminal(tty, &hidden)?;
        Ok(guard)
    }
}

impl Drop for NoEcho<'_> {
    fn drop(&mut self) {
        let _ = set_terminal(self.tty, &self.original);
    }
}

fn set_terminal(tty: &File, settings: &Termios) -> io::Result<()> {
    // tcsetattr can stop a background job with SIGTTOU. Restoration must
    // still work if another process took the foreground meanwhile.
    // SAFETY: the signal sets point to valid writable memory and the
    // thread's original mask is restored using the value written by libc.
    unsafe {
        let mut block = std::mem::zeroed();
        libc::sigemptyset(&raw mut block);
        libc::sigaddset(&raw mut block, libc::SIGTTOU);
        let mut previous = std::mem::MaybeUninit::uninit();
        let status = libc::pthread_sigmask(
            libc::SIG_BLOCK,
            &raw const block,
            previous.as_mut_ptr(),
        );
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        let result = loop {
            let result =
                termios::tcsetattr(tty, OptionalActions::Flush, settings);
            if result != Err(rustix::io::Errno::INTR) {
                break result.map_err(io::Error::from);
            }
        };
        libc::pthread_sigmask(
            libc::SIG_SETMASK,
            previous.as_ptr(),
            std::ptr::null_mut(),
        );
        result
    }
}

// The CLI holds one prompt at a time. The handler performs only a lock-free
// store; terminal or child cleanup runs on the prompting thread.
static CANCELLED: AtomicBool = AtomicBool::new(false);
const POLL_INTERVAL: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 50_000_000,
};

extern "C" fn cancel_prompt(_: libc::c_int) {
    CANCELLED.store(true, Ordering::Relaxed);
}

struct CancelSignals {
    previous: Vec<(libc::c_int, libc::sigaction)>,
}

impl CancelSignals {
    fn new() -> io::Result<Self> {
        CANCELLED.store(false, Ordering::Relaxed);
        let mut guard = Self {
            previous: Vec::new(),
        };
        for signal in [
            libc::SIGINT,
            libc::SIGTERM,
            libc::SIGHUP,
            libc::SIGQUIT,
            libc::SIGTSTP,
            libc::SIGTTIN,
            libc::SIGTTOU,
        ] {
            // SAFETY: sigaction receives valid pointers and the old handler
            // is read only after libc reports that it initialized the value.
            let previous = unsafe {
                let mut action: libc::sigaction = std::mem::zeroed();
                #[allow(clippy::as_conversions)]
                let handler =
                    cancel_prompt as *const () as libc::sighandler_t;
                action.sa_sigaction = handler;
                libc::sigemptyset(&raw mut action.sa_mask);
                let mut previous = std::mem::MaybeUninit::uninit();
                if libc::sigaction(
                    signal,
                    &raw const action,
                    previous.as_mut_ptr(),
                ) == -1
                {
                    return Err(io::Error::last_os_error());
                }
                previous.assume_init()
            };
            guard.previous.push((signal, previous));
        }
        Ok(guard)
    }

    fn poll(
        agent: BorrowedFd<'_>,
        input: Option<BorrowedFd<'_>>,
        timeout: Timespec,
    ) -> anyhow::Result<PollFlags> {
        Self::check()?;
        let mut events = [
            PollFd::from_borrowed_fd(agent, PollFlags::IN),
            PollFd::from_borrowed_fd(input.unwrap_or(agent), PollFlags::IN),
        ];
        let count = if input.is_some() { 2 } else { 1 };
        match poll(&mut events[..count], Some(&timeout)) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => {
                Self::check()?;
                return Ok(PollFlags::empty());
            }
            Err(error) => return Err(error.into()),
        }
        Self::check()?;
        // During a prompt the agent is waiting for our reply. Readability
        // here means the connection has ended or the state is out of sync.
        if !events[0].revents().is_empty() {
            bail!("prompt cancelled: agent connection ended");
        }
        Ok(events[1].revents())
    }

    fn wait_for(
        agent: BorrowedFd<'_>,
        input: BorrowedFd<'_>,
    ) -> anyhow::Result<PollFlags> {
        loop {
            let ready = Self::poll(agent, Some(input), POLL_INTERVAL)?;
            if !ready.is_empty() {
                return Ok(ready);
            }
        }
    }

    fn check_agent(agent: BorrowedFd<'_>) -> anyhow::Result<()> {
        Self::poll(agent, None, Timespec::default()).map(|_| ())
    }

    fn check() -> anyhow::Result<()> {
        if CANCELLED.load(Ordering::Relaxed) {
            bail!("prompt cancelled");
        }
        Ok(())
    }
}

impl Drop for CancelSignals {
    fn drop(&mut self) {
        for (signal, previous) in &self.previous {
            // SAFETY: previous is the initialized disposition saved by sigaction.
            unsafe {
                libc::sigaction(*signal, previous, std::ptr::null_mut())
            };
        }
    }
}

#[cfg(target_os = "linux")]
mod gui {
    use std::os::unix::process::CommandExt as _;
    use std::process::{Child, Command, ExitStatus, Stdio};

    use super::*;

    pub(super) fn password(
        title: &str,
        agent: BorrowedFd<'_>,
    ) -> anyhow::Result<rbw::locked::Password> {
        let _signals = CancelSignals::new()?;
        CancelSignals::check_agent(agent)?;
        let mut dialog =
            launch(&["--password", &format!("--title=rbw · {title}")])?;
        let mut output =
            dialog.0.stdout.take().context("missing dialog output")?;
        let mut buffer = rbw::locked::Vec::new();
        buffer.zero();
        let limit = MAX_PASSWORD_BYTES + 2;
        let mut length = 0;
        loop {
            CancelSignals::wait_for(agent, output.as_fd())?;
            match output.read(&mut buffer.data_mut()[length..limit]) {
                Ok(0) => break,
                Ok(count) => length += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    continue
                }
                Err(error) => return Err(error.into()),
            }
            if length == limit {
                bail!("prompt input exceeds {MAX_PASSWORD_BYTES} bytes");
            }
        }
        dialog.wait(agent)?;
        finish_password(buffer, length)
    }

    pub(super) fn confirm(
        description: &str,
        agent: BorrowedFd<'_>,
    ) -> anyhow::Result<()> {
        let _signals = CancelSignals::new()?;
        CancelSignals::check_agent(agent)?;
        let mut dialog = launch(&[
            "--question",
            "--title=rbw",
            "--no-markup",
            "--default-cancel",
            &format!("--text={description}"),
        ])?;
        dialog.wait(agent)
    }

    fn launch(args: &[&str]) -> anyhow::Result<Dialog> {
        if !available(Mode::Gui) {
            bail!("GUI prompt requires an X11 or Wayland display");
        }
        let mut command = Command::new("zenity");
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped());
        // SAFETY: pre_exec runs only async-signal-safe operations and never
        // touches the parent's Rust locks or heap before executing Zenity.
        unsafe {
            use rustix::process::{self, Signal};

            let parent = process::getpid();
            command.pre_exec(move || {
                process::set_parent_process_death_signal(Some(Signal::KILL))?;
                if process::getppid() != Some(parent) {
                    // The parent exited before the death signal was installed.
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
        command
            .spawn()
            .map(Dialog)
            .context("could not start Zenity for the GUI prompt")
    }

    struct Dialog(Child);

    impl Dialog {
        fn wait(&mut self, agent: BorrowedFd<'_>) -> anyhow::Result<()> {
            loop {
                CancelSignals::check()?;
                if let Some(status) = self.0.try_wait()? {
                    CancelSignals::check_agent(agent)?;
                    return dialog_result(status);
                }
                CancelSignals::poll(agent, None, POLL_INTERVAL)?;
            }
        }
    }

    impl Drop for Dialog {
        fn drop(&mut self) {
            if !matches!(self.0.try_wait(), Ok(Some(_))) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    fn dialog_result(status: ExitStatus) -> anyhow::Result<()> {
        match status.code() {
            Some(0) => Ok(()),
            Some(1) => Err(anyhow!("GUI prompt cancelled")),
            _ => Err(anyhow!("Zenity prompt failed: {status}")),
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod gui {
    use std::os::fd::BorrowedFd;

    pub(super) fn password(
        _: &str,
        _: BorrowedFd<'_>,
    ) -> anyhow::Result<rbw::locked::Password> {
        anyhow::bail!("GUI prompts require Zenity on Linux");
    }

    pub(super) fn confirm(_: &str, _: BorrowedFd<'_>) -> anyhow::Result<()> {
        anyhow::bail!("GUI prompts require Zenity on Linux");
    }
}
