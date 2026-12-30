//! `sandbar-guest`: puts E2B's envd into any OCI machine.
//!
//! virtax starts a guest service from files of its own that the worker puts into the machine, so the image the machine
//! boots needs nothing of sandbar or E2B in it. This program is that service. It makes the account E2B's clients
//! expect, keeps envd running, and answers init's two calls.
//!
//! `sandbar-guest hold` is the machine's own command. It does nothing and stays, as a machine whose command ends would
//! not. `sandbar-guest listens PORT` says whether something here listens on a port, in an image without a tool for it.

#[cfg_attr(not(unix), allow(dead_code))]
mod account;

#[cfg(unix)]
mod service {
    use std::error::Error;
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown};
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    use tokio::net::{TcpStream, UnixListener};
    use tokio::process::Command;
    use tokio::signal::unix::{SignalKind, signal};
    use tokio::time::timeout;
    use tokio_stream::wrappers::UnixListenerStream;
    use tonic::{Request, Response, Status};

    use crate::account;
    use proto::guest_server::{Guest, GuestServer};
    use proto::{ConfigureAnswer, ConfigureRequest, HookAnswer, HookRequest};

    #[allow(clippy::unwrap_used, clippy::expect_used)]
    mod proto {
        tonic::include_proto!("virtax.init");
    }

    const METADATA: (Ipv4Addr, u16) = (Ipv4Addr::new(169, 254, 169, 254), 80);
    const METADATA_TRY: Duration = Duration::from_millis(100);
    const METADATA_WITHIN: Duration = Duration::from_secs(3);

    struct Answers;

    #[tonic::async_trait]
    impl Guest for Answers {
        async fn configure(&self, asked: Request<ConfigureRequest>) -> Result<Response<ConfigureAnswer>, Status> {
            println!("this is machine {}", asked.into_inner().machine);
            Ok(Response::new(ConfigureAnswer { configured: true }))
        }

        async fn hook(&self, asked: Request<HookRequest>) -> Result<Response<HookAnswer>, Status> {
            match asked.into_inner().moment() {
                // A point holds the page cache, so a sandbox that keeps its memory loses nothing. One made from the
                // point's disk alone does, unless what was written has reached the disk.
                proto::Hook::BeforeCapture => sync().await.map_err(|error| Status::internal(error.to_string()))?,
                // The machine is not said to run until this answers. The first thing envd does then is to ask the
                // metadata service who it is by now, and on a network that is not there yet it would wait long.
                proto::Hook::AfterStartFromPoint | proto::Hook::AfterWake => metadata_answers().await,
            }
            Ok(Response::new(HookAnswer { done: true }))
        }
    }

    async fn metadata_answers() {
        let began = Instant::now();
        let mut tries = 0;
        while began.elapsed() < METADATA_WITHIN {
            tries += 1;
            if let Ok(Ok(_)) = timeout(METADATA_TRY, TcpStream::connect(METADATA)).await {
                println!("the metadata service answered in {} ms, at try {tries}", began.elapsed().as_millis());
                return;
            }
        }
        eprintln!("the metadata service did not answer in {} ms and {tries} tries", began.elapsed().as_millis());
    }

    async fn sync() -> std::io::Result<()> {
        // `sync(2)`: every file system, not one file or directory.
        tokio::task::spawn_blocking(rustix::fs::sync).await.map_err(std::io::Error::other)
    }

    /// Writes one of the account files, whose owner and mode stay: who may read shadow is the image's to say.
    fn rewrite(path: &str, text: &str) -> std::io::Result<()> {
        let was = std::fs::metadata(path).ok();
        write(path, text, was.as_ref().map_or(0o644, |was| was.mode() & 0o7777))?;
        was.map_or(Ok(()), |was| chown(path, Some(was.uid()), Some(was.gid())))
    }

    fn write(path: &str, text: &str, mode: u32) -> std::io::Result<()> {
        // Beside it and then renamed, so that no program ever reads half an account file.
        let beside = format!("{path}.sandbar");
        // With its mode from the start: shadow is for nobody else to read, not for a moment.
        let _ = std::fs::remove_file(&beside);
        let mut file = OpenOptions::new().write(true).create_new(true).mode(mode).open(&beside)?;
        file.write_all(text.as_bytes())?;
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        std::fs::rename(&beside, path)
    }

    fn make_account() -> std::io::Result<()> {
        let read = |path| std::fs::read_to_string(path).unwrap_or_default();
        let shell = if Path::new("/bin/bash").exists() { "/bin/bash" } else { "/bin/sh" };
        let shadow = std::fs::read_to_string("/etc/shadow").ok();
        let made = account::needed(&read("/etc/passwd"), &read("/etc/group"), shadow.as_deref(), shell);
        let Some(made) = made else { return Ok(()) };
        rewrite("/etc/group", &made.group)?;
        if let Some(shadow) = &made.shadow {
            rewrite("/etc/shadow", shadow)?;
        }
        // Last, as it is what says that the account is there.
        rewrite("/etc/passwd", &made.passwd)?;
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
        tokio::select! {
            _ = stop.recv() => {}
            _ = interrupt.recv() => {}
        }
        Ok(())
    }

    pub async fn listens() -> Result<(), Box<dyn Error>> {
        let port: u16 = std::env::args().nth(2).ok_or("name a port")?.parse()?;
        let (four, six) = tokio::join!(
            TcpStream::connect((Ipv4Addr::LOCALHOST, port)),
            TcpStream::connect((Ipv6Addr::LOCALHOST, port)),
        );
        four.or(six).map(drop).map_err(Into::into)
    }
}

#[cfg(unix)]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    match std::env::args().nth(1).as_deref() {
        Some("hold") => service::hold().await,
        Some("listens") => service::listens().await,
        Some("serve") => service::serve().await,
        _ => Err("usage: sandbar-guest hold | listens PORT | serve SOCKET".into()),
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("sandbar-guest runs inside a virtax machine, which is Linux");
    std::process::exit(2);
}
