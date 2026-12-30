//! What sandbar remembers of a sandbox, kept in the labels of its own machine.
//!
//! There is no database. A label is agreed by the cluster's Raft log together with the machine it is on, so the record
//! cannot outlive the machine, get lost before it, or disagree with it, and a gateway that starts anywhere with the
//! same secret takes every sandbox over by listing machines.
//!
//! virtax allows 64 labels of at most 255 bytes. The caller's metadata and network configuration are each one JSON
//! text that is cut into numbered labels, and a record that does not fit is refused before anything is made.

use std::collections::BTreeMap;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::egress::NetworkConfig;
use crate::identity::SandboxId;

pub type Labels = BTreeMap<String, String>;

pub const MOST_LABELS: usize = 64;
pub const MOST_VALUE: usize = 255;

/// On everything sandbar makes, so that what it left behind can be found.
pub const OWNER: &str = "sandbar.owner";
pub const ID: &str = "sandbar.id";
/// The hash the metadata service gives envd.
pub const TOKEN_HASH: &str = "sandbar.token-sha512";
pub const TEMPLATE: &str = "sandbar.template";

pub const ALIAS: &str = "sandbar.alias";
const STARTED: &str = "sandbar.started";
/// When it is over, in milliseconds since the epoch.
pub const ENDS: &str = "sandbar.ends";
const ON_TIMEOUT: &str = "sandbar.on-timeout";
const AUTO_RESUME: &str = "sandbar.auto-resume";
const USER: &str = "sandbar.user";
const WORKDIR: &str = "sandbar.workdir";
const TIMEOUT: &str = "sandbar.timeout";
const REQUEST: &str = "sandbar.request";
const NETWORK: &str = "sandbar.network.";
const INTERNET: &str = "sandbar.internet";
pub const ENVD: &str = "sandbar.envd";
pub const DISK: &str = "sandbar.disk-mb";
const METADATA: &str = "sandbar.metadata.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnTimeout {
    Kill,
    /// Hibernate: memory and disk are kept.
    Pause,
    /// Stop: the disk alone is kept, and the sandbox boots again when it is resumed.
    PauseFilesystem,
}

impl OnTimeout {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Kill => "kill",
            Self::Pause => "pause",
            Self::PauseFilesystem => "pause-filesystem",
        }
    }

    fn read(text: &str) -> Option<Self> {
        [Self::Kill, Self::Pause, Self::PauseFilesystem].into_iter().find(|known| known.as_str() == text)
    }
}

/// Times are milliseconds since the Unix epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub id: SandboxId,
    pub template: String,
    pub alias: Option<String>,
    pub started: u64,
    pub ends: u64,
    pub on_timeout: OnTimeout,
    pub auto_resume: bool,
    /// How long the caller last gave it, in milliseconds. A sandbox that traffic wakes gets as long again.
    pub timeout: u64,
    /// What it was asked for with, when the request had an idempotency key: the hash of the request.
    pub request: Option<String>,
    pub network: NetworkConfig,
    /// What the caller said of the internet, when anything.
    pub internet: Option<bool>,
    pub envd: String,
    pub disk_mb: u64,
    /// Whom its commands run as when they do not say, and where. envd has it in its memory, and is told it again when
    /// the sandbox boots without.
    pub user: String,
    pub workdir: Option<String>,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TooLarge {
    #[error("this is too large to keep: it needs {needed} labels and {room} are free")]
    Labels { needed: usize, room: usize },
    #[error("{0} is longer than {MOST_VALUE} bytes")]
    Value(&'static str),
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("the machine's label {0} is missing or cannot be read")]
pub struct Unreadable(pub &'static str);

impl Record {
    pub fn labels(&self, token_hash: &str) -> Result<Labels, TooLarge> {
        let mut labels = Labels::new();
        let mut put = |key: &'static str, value: String| {
            if value.len() > MOST_VALUE {
                return Err(TooLarge::Value(key));
            }
            labels.insert(key.to_owned(), value);
            Ok(())
        };
        put(OWNER, "sandbox".to_owned())?;
        put(ID, self.id.to_string())?;
        put(TOKEN_HASH, token_hash.to_owned())?;
        put(TEMPLATE, self.template.clone())?;
        put(STARTED, self.started.to_string())?;
        put(ENDS, self.ends.to_string())?;
        put(ON_TIMEOUT, self.on_timeout.as_str().to_owned())?;
        put(ENVD, self.envd.clone())?;
        put(DISK, self.disk_mb.to_string())?;
        put(TIMEOUT, self.timeout.to_string())?;
        put(USER, self.user.clone())?;
        if let Some(workdir) = &self.workdir {
            put(WORKDIR, workdir.clone())?;
        }
        if self.auto_resume {
            put(AUTO_RESUME, "true".to_owned())?;
        }
        if let Some(request) = &self.request {
            put(REQUEST, request.clone())?;
        }
        if let Some(alias) = &self.alias {
            put(ALIAS, alias.clone())?;
        }
        if let Some(internet) = self.internet {
            put(INTERNET, internet.to_string())?;
        }
        if !self.metadata.is_empty() {
            put_json(&mut labels, METADATA, &self.metadata)?;
        }
        if self.network != NetworkConfig::default() {
            put_json(&mut labels, NETWORK, &self.network)?;
        }
        Ok(labels)
    }

    pub fn read(labels: &Labels) -> Result<Self, Unreadable> {
        fn told<T>(labels: &Labels, key: &'static str, read: impl FnOnce(&str) -> Option<T>) -> Result<T, Unreadable> {
            labels.get(key).and_then(|value| read(value)).ok_or(Unreadable(key))
        }
        let (network, internet) = network(labels)?;
        Ok(Self {
            id: told(labels, ID, |text| text.parse().ok())?,
            template: told(labels, TEMPLATE, |text| Some(text.to_owned()))?,
            alias: labels.get(ALIAS).cloned(),
            started: told(labels, STARTED, |text| text.parse().ok())?,
            ends: told(labels, ENDS, |text| text.parse().ok())?,
            on_timeout: told(labels, ON_TIMEOUT, OnTimeout::read)?,
            auto_resume: labels.contains_key(AUTO_RESUME),
            timeout: told(labels, TIMEOUT, |text| text.parse().ok())?,
            request: labels.get(REQUEST).cloned(),
            user: told(labels, USER, |text| Some(text.to_owned()))?,
            workdir: labels.get(WORKDIR).cloned(),
            network,
            internet,
            envd: told(labels, ENVD, |text| Some(text.to_owned()))?,
            disk_mb: told(labels, DISK, |text| text.parse().ok())?,
            metadata: get_json(labels, METADATA)?,
        })
    }
}

/// What a machine's labels say of its network: all of a record that sandbar's host service has to know.
pub fn network(labels: &Labels) -> Result<(NetworkConfig, Option<bool>), Unreadable> {
    Ok((get_json(labels, NETWORK)?, labels.get(INTERNET).and_then(|text| text.parse().ok())))
}

/// Writes a value as one JSON text over as many labels as it takes: `PREFIX00`, `PREFIX01` and on.
pub fn put_json<T: Serialize>(labels: &mut Labels, prefix: &str, value: &T) -> Result<(), TooLarge> {
    let text = serde_json::to_string(value).unwrap_or_default();
    let pieces = cut(&text);
    let room = MOST_LABELS.saturating_sub(labels.len()).min(100);
    if pieces.len() > room {
        return Err(TooLarge::Labels { needed: pieces.len(), room });
    }
    labels.extend(pieces.into_iter().enumerate().map(|(at, piece)| (format!("{prefix}{at:02}"), piece.to_owned())));
    Ok(())
}

/// Reads what [`put_json`] wrote, or the default when there is none of it.
pub fn get_json<T: Default + DeserializeOwned>(labels: &Labels, prefix: &'static str) -> Result<T, Unreadable> {
    // The labels are in the order of their keys, and the pieces' numbers all have two digits.
    let text: String = labels
        .range(prefix.to_owned()..)
        .take_while(|(key, _)| key.starts_with(prefix))
        .map(|(_, piece)| piece.as_str())
        .collect();
    if text.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_str(&text).map_err(|_| Unreadable(prefix))
}

/// Cuts a text into pieces a label can hold, never inside a character.
fn cut(mut text: &str) -> Vec<&str> {
    let mut pieces = Vec::new();
    while !text.is_empty() {
        let mut end = text.len().min(MOST_VALUE);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let (piece, rest) = text.split_at(end);
        pieces.push(piece);
        text = rest;
    }
    pieces
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> Record {
        Record {
            id: SandboxId::random(),
            template: "base".to_owned(),
            alias: None,
            started: 1_767_000_000_000,
            ends: 1_767_000_300_000,
            on_timeout: OnTimeout::Kill,
            auto_resume: false,
            timeout: 300_000,
            request: None,
            network: NetworkConfig::default(),
            internet: None,
            envd: "0.14.0".to_owned(),
            disk_mb: 10_240,
            user: "user".to_owned(),
            workdir: None,
            metadata: BTreeMap::new(),
        }
    }

    fn there_and_back(record: &Record) {
        let labels = record.labels(&"a".repeat(128)).unwrap();
        assert!(labels.len() <= MOST_LABELS);
        assert!(labels.iter().all(|(key, value)| key.len() <= 63 && value.len() <= MOST_VALUE));
        assert_eq!(&Record::read(&labels).unwrap(), record);
    }

    #[test]
    fn a_record_is_read_back_as_it_was() {
        there_and_back(&record());
        for on_timeout in [OnTimeout::Pause, OnTimeout::PauseFilesystem] {
            for flag in [true, false] {
                there_and_back(&Record {
                    alias: Some("python".to_owned()),
                    workdir: Some("/app".to_owned()),
                    on_timeout,
                    auto_resume: flag,
                    request: Some("f".repeat(64)),
                    network: NetworkConfig {
                        allow_public_traffic: Some(flag),
                        https_ports: Some((1..=128).map(|n| 65_000 + n).collect()),
                        ..NetworkConfig::default()
                    },
                    internet: Some(flag),
                    ..record()
                });
            }
        }
    }

    #[test]
    fn long_metadata_is_cut_between_characters_and_put_together_again() {
        // Characters of one to four bytes, so that a cut falls inside one at every offset.
        let long: String = "aé漢🦀".chars().cycle().take(3000).collect();
        for shift in 0..4 {
            let metadata = BTreeMap::from([
                ("k".repeat(shift + 1), long.clone()),
                ("quote\"and\\slash".to_owned(), "\n\t".to_owned()),
            ]);
            there_and_back(&Record { metadata, ..record() });
        }
    }

    #[test]
    fn metadata_that_does_not_fit_is_refused_and_not_cut_short() {
        let metadata = BTreeMap::from([("k".to_owned(), "v".repeat(64 * 255))]);
        let refused = Record { metadata, ..record() }.labels("h").unwrap_err();
        assert!(matches!(refused, TooLarge::Labels { needed, room } if needed > room));
    }

    #[test]
    fn a_machine_that_is_no_sandbox_is_not_read_as_one() {
        assert_eq!(Record::read(&Labels::new()), Err(Unreadable(ID)));
        let mut labels = record().labels("h").unwrap();
        labels.insert(ENDS.to_owned(), "soon".to_owned());
        assert_eq!(Record::read(&labels), Err(Unreadable(ENDS)));
    }
}
