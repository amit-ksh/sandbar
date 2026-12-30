//! `sandbar-guest`: puts E2B's envd into any OCI machine.
//!
//! virtax starts a guest service from files of its own that the worker puts into the machine, so the image the machine
//! boots needs nothing of sandbar or E2B in it. This program is that service. It makes the account E2B's clients
//! expect, keeps envd running, and answers init's two calls.
//!
//! `sandbar-guest hold [COMMAND]` is the machine's own command. It runs a template's command beside envd, and stays when
//! that ends, as the machine would not.

#[cfg_attr(not(unix), allow(dead_code))]
mod account;

#[cfg(unix)]
mod service {
    use std::error::Error;
    use std::os::unix::fs::{PermissionsExt, chown};
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::time::Duration;

    use tokio::net::UnixListener;
    use tokio::process::Command;
    use tokio::signal::unix::{SignalKind, signal};
    use tokio_stream::wrappers::UnixListenerStream;
    use tonic::{Request, Response, Status};

    use crate::account;
    use proto::guest_server::{Guest, GuestServer};
    use proto::{ConfigureAnswer, ConfigureRequest, HookAnswer, HookRequest};

    #[allow(clippy::unwrap_used, clippy::expect_used)]
    mod proto {
        tonic::include_proto!("virtax.init");
    }

    struct Answers;

    #[tonic::async_trait]
    impl Guest for Answers {
        async fn configure(&self, asked: Request<ConfigureRequest>) -> Result<Response<ConfigureAnswer>, Status> {
            println!("this is machine {}", asked.into_inner().machine);
            Ok(Response::new(ConfigureAnswer { configured: true }))
        }

        async fn hook(&self, asked: Request<HookRequest>) -> Result<Response<HookAnswer>, Status> {
            // A point holds the page cache, so a sandbox that keeps its memory loses nothing. One made from the
            // point's disk alone does, unless what was written has reached the disk.
            if asked.into_inner().moment() == proto::Hook::BeforeCapture {
                sync().await.map_err(|error| Status::internal(error.to_string()))?;
            }
            Ok(Response::new(HookAnswer { done: true }))
        }
    }

    async fn sync() -> std::io::Result<()> {
        // `sync(2)`: every file system, not one file or directory.
        tokio::task::spawn_blocking(rustix::fs::sync).await.map_err(std::io::Error::other)
    }

    fn write(path: &str, text: &str, mode: u32) -> std::io::Result<()> {
        // Beside it and then renamed, so that no program ever reads half an account file.
        let beside = format!("{path}.sandbar");
        std::fs::write(&beside, text)?;
        std::fs::set_permissions(&beside, std::fs::Permissions::from_mode(mode))?;
        std::fs::rename(&beside, path)
    }

    fn make_account() -> std::io::Result<()> {
        let read = |path| std::fs::read_to_string(path).unwrap_or_default();
        let shell = if Path::new("/bin/bash").exists() { "/bin/bash" } else { "/bin/sh" };
        let Some(made) = account::needed(&read("/etc/passwd"), &read("/etc/group"), shell) else {
            return Ok(());
        };
        write("/etc/group", &made.group, 0o644)?;
        write("/etc/passwd", &made.passwd, 0o644)?;
        std::fs::create_dir_all(account::HOME)?;
        chown(account::HOME, Some(made.uid), Some(made.uid))?;
        if Path::new("/etc/sudoers.d").is_dir() {
            write("/etc/sudoers.d/90-sandbar", "user ALL=(ALL) NOPASSWD:ALL\n", 0o440)?;
        }
        Ok(())
    }

    async fn keep_envd(envd: PathBuf) {
        loop {
            let ended = Command::new(&envd).stdin(Stdio::null()).kill_on_drop(true).status().await;
            eprintln!("envd ended ({ended:?}) and is started again");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    pub async fn serve() -> Result<(), Box<dyn Error>> {
        let socket = std::env::args().next_back().ok_or("init names the socket last")?;
        if let Err(error) = make_account() {
            // envd still serves root, and a sandbox that says so is better than none.
            eprintln!("the account {} was not made: {error}", account::NAME);
        }
        let envd = std::env::current_exe()?.with_file_name("envd");
        let envd = tokio::spawn(keep_envd(envd));
        match std::fs::remove_file(&socket) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
        let listener = UnixListenerStream::new(UnixListener::bind(&socket)?);
        let mut stop = signal(SignalKind::terminate())?;
        tonic::transport::Server::builder()
            .add_service(GuestServer::new(Answers))
            .serve_with_incoming_shutdown(listener, async move {
                stop.recv().await;
            })
            .await?;
        envd.abort();
        let _ = envd.await;
        Ok(())
    }

    pub async fn hold() -> Result<(), Box<dyn Error>> {
        let mut stop = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let start: Vec<String> = std::env::args().skip(2).collect();
        let started = async {
            if let Some((program, arguments)) = start.split_first() {
                // The machine stays when it ends: a sandbox is there until it is killed.
                let ended = Command::new(program).args(arguments).stdin(Stdio::null()).status().await;
                eprintln!("{program} ended ({ended:?})");
            }
            std::future::pending::<()>().await;
        };
        tokio::select! {
            _ = stop.recv() => {}
            _ = interrupt.recv() => {}
            () = started => {}
        }
        Ok(())
    }
}

#[cfg(unix)]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    match std::env::args().nth(1).as_deref() {
        Some("hold") => service::hold().await,
        Some("serve") => service::serve().await,
        _ => Err("usage: sandbar-guest hold [COMMAND] | serve SOCKET".into()),
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("sandbar-guest runs inside a virtax machine, which is Linux");
    std::process::exit(2);
}
