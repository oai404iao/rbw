use anyhow::Context as _;
use tokio::io::{
    AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _,
};

pub struct Sock {
    stream: tokio::io::BufReader<tokio::net::UnixStream>,
    prompts: std::sync::Arc<tokio::sync::Mutex<()>>,
    prompt_guard: Option<tokio::sync::OwnedMutexGuard<()>>,
    interactive: bool,
}

impl Sock {
    pub fn new(
        stream: tokio::net::UnixStream,
        prompts: std::sync::Arc<tokio::sync::Mutex<()>>,
    ) -> Self {
        Self {
            stream: tokio::io::BufReader::new(stream),
            prompts,
            prompt_guard: None,
            interactive: false,
        }
    }

    pub fn set_interactive(&mut self, interactive: bool) {
        self.interactive = interactive;
    }

    pub fn can_prompt(&self) -> bool {
        self.interactive
    }

    fn begin_prompt(&mut self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.can_prompt(),
            "this operation requires interactive input; use a foreground rbw command"
        );
        anyhow::ensure!(
            self.stream.buffer().is_empty(),
            "unexpected input before prompt"
        );
        if self.prompt_guard.is_none() {
            self.prompt_guard = Some(
                self.prompts
                    .clone()
                    .try_lock_owned()
                    .context("another rbw prompt is already in progress")?,
            );
        }
        Ok(())
    }

    pub async fn prompt(
        &mut self,
        prompt: rbw::protocol::Prompt,
    ) -> anyhow::Result<rbw::locked::Password> {
        self.begin_prompt()?;
        self.send(&rbw::protocol::Response::Prompt(prompt)).await?;
        let stream = self.stream.get_mut();
        let len = usize::from(
            stream
                .read_u16()
                .await
                .context("prompt cancelled before a reply")?,
        );
        let mut secret = rbw::locked::Vec::new();
        secret.zero();
        anyhow::ensure!(
            len <= secret.data().len(),
            "invalid prompt reply length"
        );
        stream
            .read_exact(&mut secret.data_mut()[..len])
            .await
            .context("incomplete prompt reply")?;
        secret.truncate(len);
        Ok(rbw::locked::Password::new(secret))
    }

    pub async fn confirm(
        &mut self,
        description: String,
    ) -> anyhow::Result<()> {
        self.begin_prompt()?;
        self.send(&rbw::protocol::Response::Confirm { description })
            .await?;
        anyhow::ensure!(
            self.stream
                .get_mut()
                .read_u8()
                .await
                .context("confirmation cancelled before a reply")?
                == 1,
            "invalid confirmation reply"
        );
        Ok(())
    }

    pub async fn disconnected(&self) -> std::io::Result<()> {
        let stream = self.stream.get_ref();
        loop {
            stream.readable().await?;
            match stream.try_read(&mut [0; 1]) {
                Ok(_) => return Ok(()),
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
    }

    pub async fn send(
        &mut self,
        res: &rbw::protocol::Response,
    ) -> anyhow::Result<()> {
        if let rbw::protocol::Response::Error { error } = res {
            log::warn!("{error}");
        }
        let stream = self.stream.get_mut();
        stream
            .write_all(
                &serde_json::to_vec(res)
                    .context("failed to serialize message")?,
            )
            .await
            .context("failed to write message to socket")?;
        stream
            .write_all(b"\n")
            .await
            .context("failed to write message to socket")?;
        Ok(())
    }

    pub async fn recv(
        &mut self,
    ) -> anyhow::Result<std::result::Result<rbw::protocol::Request, String>>
    {
        let mut line = String::new();
        self.stream
            .read_line(&mut line)
            .await
            .context("failed to read message from socket")?;
        Ok(serde_json::from_str(&line)
            .map_err(|e| format!("failed to parse agent request: {e}")))
    }
}

pub fn listen() -> anyhow::Result<tokio::net::UnixListener> {
    let path = rbw::dirs::socket_file();
    // if the socket already doesn't exist, that's fine
    let _ = std::fs::remove_file(&path);
    let sock = tokio::net::UnixListener::bind(&path)
        .context("failed to listen on socket")?;
    log::debug!("listening on socket {}", path.to_string_lossy());
    Ok(sock)
}
