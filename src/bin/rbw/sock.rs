use std::io::{BufRead as _, Write as _};
use std::os::fd::AsFd as _;

use anyhow::Context as _;

pub struct Sock(std::io::BufReader<std::os::unix::net::UnixStream>);

impl Sock {
    // Keep the I/O error so callers can distinguish an agent that is not running.
    pub fn connect() -> std::io::Result<Self> {
        let stream = std::os::unix::net::UnixStream::connect(
            rbw::dirs::socket_file(),
        )?;
        Ok(Self(std::io::BufReader::new(stream)))
    }

    pub fn send(
        &mut self,
        msg: &rbw::protocol::Request,
    ) -> anyhow::Result<()> {
        let stream = self.0.get_mut();
        stream
            .write_all(
                &serde_json::to_vec(msg)
                    .context("failed to serialize message to agent")?,
            )
            .context("failed to send message to agent")?;
        stream
            .write_all(b"\n")
            .context("failed to send message to agent")?;
        Ok(())
    }

    pub fn recv(&mut self) -> anyhow::Result<rbw::protocol::Response> {
        let mut line = String::new();
        self.0
            .read_line(&mut line)
            .context("failed to read message from agent")?;
        serde_json::from_str(&line)
            .context("failed to parse message from agent")
    }

    pub fn recv_with_prompts(
        &mut self,
        mode: crate::prompt::Mode,
    ) -> anyhow::Result<rbw::protocol::Response> {
        loop {
            match self.recv()? {
                rbw::protocol::Response::Prompt(prompt) => {
                    static PROTECT_PROCESS: std::sync::Once =
                        std::sync::Once::new();
                    PROTECT_PROCESS.call_once(|| {
                        if let Err(e) = rbw::debugger::disable_tracing() {
                            log::warn!("{e}");
                        }
                    });
                    let password = crate::prompt::read(
                        mode,
                        &prompt,
                        self.0.get_ref().as_fd(),
                    )?;
                    let len = u16::try_from(password.password().len())
                        .context("prompt reply is too long")?;
                    let stream = self.0.get_mut();
                    stream
                        .write_all(&len.to_be_bytes())
                        .context("failed to send prompt reply to agent")?;
                    stream
                        .write_all(password.password())
                        .context("failed to send prompt reply to agent")?;
                }
                rbw::protocol::Response::Confirm { description } => {
                    crate::prompt::confirm(
                        mode,
                        &description,
                        self.0.get_ref().as_fd(),
                    )?;
                    self.0
                        .get_mut()
                        .write_all(&[1])
                        .context("failed to confirm operation to agent")?;
                }
                response => return Ok(response),
            }
        }
    }
}
