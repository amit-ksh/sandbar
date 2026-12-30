//! The files a template's COPY steps bring, as the archives E2B's SDK uploads. They are here only until the step that
//! needs them has run: one that is gone is asked for again.

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use axum::body::Body;
use futures_util::{StreamExt, stream};
use tokio::fs::{self, File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::cluster::Fault;

const KEPT: Duration = Duration::from_secs(24 * 3600);
const LARGEST: u64 = 8 * 1024 * 1024 * 1024;
const CHUNK: usize = 256 * 1024;

pub struct Files(PathBuf);

fn failed(error: impl std::fmt::Display) -> Fault {
    Fault::Internal(format!("the uploaded files: {error}"))
}

/// The SDK names an archive by a SHA-256 of what goes into it. It is part of a path here, so nothing else will do.
#[must_use]
pub fn is_hash(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl Files {
    #[must_use]
    pub const fn new(at: PathBuf) -> Self {
        Self(at)
    }

    fn path(&self, hash: &str) -> Result<PathBuf, Fault> {
        if !is_hash(hash) {
            return Err(Fault::Invalid("the files' hash is no SHA-256 in lowercase hex".to_owned()));
        }
        Ok(self.0.join(format!("{hash}.tar")))
    }

    /// Whether an archive is here. One that is stays for the build that asks.
    pub async fn has(&self, hash: &str) -> Result<bool, Fault> {
        let path = self.path(hash)?;
        let Ok(file) = OpenOptions::new().append(true).open(path).await else { return Ok(false) };
        file.into_std().await.set_modified(SystemTime::now()).map_err(failed)?;
        Ok(true)
    }

    pub async fn keep(&self, hash: &str, body: Body) -> Result<(), Fault> {
        let path = self.path(hash)?;
        fs::create_dir_all(&self.0).await.map_err(failed)?;
        // Renamed once it is whole, so that a build never reads half of one, and two uploads of one do not mix.
        let beside = path.with_extension(sandbar_core::identity::build_id());
        let written = async {
            let mut file = File::create(&beside).await.map_err(failed)?;
            let mut body = body.into_data_stream();
            let mut size = 0;
            while let Some(chunk) = body.next().await {
                let chunk = chunk.map_err(|error| Fault::Invalid(format!("the upload broke off: {error}")))?;
                size += chunk.len() as u64;
                if size > LARGEST {
                    return Err(Fault::Invalid("the files are larger than 8 GiB".to_owned()));
                }
                file.write_all(&chunk).await.map_err(failed)?;
            }
            file.flush().await.map_err(failed)?;
            fs::rename(&beside, &path).await.map_err(failed)
        }
        .await;
        if written.is_err() {
            let _ = fs::remove_file(&beside).await;
        }
        written
    }

    /// An archive's size and its content.
    pub async fn read(&self, hash: &str) -> Result<(u64, Body), Fault> {
        let file = File::open(self.path(hash)?).await.map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => Fault::Invalid(format!("the files {hash} were not uploaded")),
            _ => failed(error),
        })?;
        let size = file.metadata().await.map_err(failed)?.len();
        let chunks = stream::try_unfold(file, |mut file| async move {
            let mut chunk = Vec::with_capacity(CHUNK);
            let read = file.read_buf(&mut chunk).await?;
            Ok::<_, std::io::Error>((read > 0).then_some((chunk, file)))
        });
        Ok((size, Body::from_stream(chunks)))
    }

    /// Removes what no build has asked for in a day, uploads that broke off among them.
    pub async fn sweep(&self) -> usize {
        let Ok(mut entries) = fs::read_dir(&self.0).await else { return 0 };
        let mut swept = 0;
        while let Ok(Some(entry)) = entries.next_entry().await {
            let old = entry
                .metadata()
                .await
                .and_then(|about| about.modified())
                .is_ok_and(|modified| SystemTime::now().duration_since(modified).is_ok_and(|unused| unused > KEPT));
            if old && fs::remove_file(entry.path()).await.is_ok() {
                swept += 1;
            }
        }
        swept
    }
}
