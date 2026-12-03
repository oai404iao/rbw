pub const VERSION: u32 = {
    const fn unwrap(res: &Result<u32, std::num::ParseIntError>) -> u32 {
        match res {
            Ok(t) => *t,
            Err(_) => panic!("failed to parse cargo version"),
        }
    }

    let major = env!("CARGO_PKG_VERSION_MAJOR");
    let minor = env!("CARGO_PKG_VERSION_MINOR");
    let patch = env!("CARGO_PKG_VERSION_PATCH");

    // The fork uses a bidirectional protocol for foreground prompts.
    unwrap(&u32::from_str_radix(major, 10)) * 1_000_000
        + unwrap(&u32::from_str_radix(minor, 10)) * 1_000_000
        + unwrap(&u32::from_str_radix(patch, 10)) * 1_000_000
        + 2
};

#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct Request {
    #[serde(default)]
    interactive: bool,
    action: Action,
}

impl Request {
    pub fn new(action: Action) -> Self {
        Self {
            interactive: false,
            action,
        }
    }

    #[must_use]
    pub fn with_interaction(mut self) -> Self {
        self.interactive = true;
        self
    }

    pub fn into_parts(self) -> (Action, bool) {
        (self.action, self.interactive)
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct Prompt {
    pub label: String,
    pub description: String,
    pub error: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "type")]
pub enum Action {
    Login,
    Register,
    Unlock,
    CheckLock,
    Lock,
    Sync,
    SyncInteractive,
    Decrypt {
        cipherstring: String,
        entry_key: Option<String>,
        org_id: Option<String>,
    },
    Encrypt {
        plaintext: String,
        org_id: Option<String>,
    },
    ClipboardStore {
        text: String,
    },
    Quit,
    Version,
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "type")]
pub enum Response {
    Ack,
    Prompt(Prompt),
    Confirm { description: String },
    Error { error: String },
    Decrypt { plaintext: String },
    Encrypt { cipherstring: String },
    Version { version: u32 },
}
