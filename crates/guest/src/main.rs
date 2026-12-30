//! `sandbar-guest`: puts E2B's envd into any OCI machine.
//!
//! virtax starts a guest service from files of its own that the worker puts into the machine, so the image the machine
//! boots needs nothing of sandbar or E2B in it. This program is that service. It makes the account E2B's clients
//! expect, keeps envd running, and answers init's two calls.
//!
//! `sandbar-guest hold` is the machine's own command. It does nothing and stays, as a machine whose command ends would
//! not. `sandbar-guest listens PORT` says whether something here listens on a port, in an image without a tool for it.
//! `sandbar-guest turns TEXT` takes on what is to go out by the host service from now on, once that knows it too.

#[cfg_attr(not(unix), allow(dead_code))]
mod account;
#[cfg_attr(not(unix), allow(dead_code))]
mod ports;
#[cfg_attr(not(unix), allow(dead_code))]
mod turn;

#[cfg(unix)]
mod service {
    use std::error::Error;
    use std::fs::OpenOptions;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown};
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    use rustix::net::netlink::{NETFILTER, SocketAddrNetlink};
    use rustix::net::sockopt::{Timeout, set_socket_timeout};
    use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, bind, recv, sendto, socket_with};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpStream, UnixListener};
    use tokio::process::Command;
    use tokio::signal::unix::{SignalKind, signal};
    use tokio::time::timeout;
    use tokio_stream::wrappers::UnixListenerStream;
    use tonic::{Request, Response, Status};

    use crate::turn::{Turns, say, way_out};
    use crate::{account, ports};
    use proto::guest_server::{Guest, GuestServer};
    use proto::{ConfigureAnswer, ConfigureRequest, HookAnswer, HookRequest};

    #[allow(clippy::unwrap_used, clippy::expect_used)]
    mod proto {
        tonic::include_proto!("virtax.init");
    }

    const SERVICE: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);
    const METADATA: (Ipv4Addr, u16) = (SERVICE, 80);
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
                proto::Hook::AfterStartFromPoint => {
                    if let Err(error) = leave_from_other_ports() {
                        eprintln!("connections leave from the ports its source's would: {error}");
                    }
                    learn().await;
                }
                proto::Hook::AfterWake => learn().await,
            }
            Ok(Response::new(HookAnswer { done: true }))
        }
    }

    /// The machine is not said to run until this is done. The first thing envd does then is to ask the metadata service
    /// who it is by now, and on a network that is not there yet it would wait long. Whatever its memory says it may reach
    /// by name was its source's, too.
    async fn learn() {
        if let Some(text) = told(|_| true).await
            && let Err(error) = turn(&text)
        {
            // It reaches less than it may, and never more.
            eprintln!("what goes out by the host service is not turned to it: {error}");
        }
    }

    fn leave_from_other_ports() -> std::io::Result<()> {
        // init has had the kernel draw its random numbers anew by now, so no two copies read the same.
        let mut random = [0; 2];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
        match ports::moved(&std::fs::read_to_string(ports::RANGE)?, u16::from_ne_bytes(random)) {
            Some(range) => std::fs::write(ports::RANGE, range),
            None => Ok(()),
        }
    }

    /// Asks the host service what to turn, until it gives an answer that will do.
    async fn told(will_do: impl Fn(&str) -> bool) -> Option<String> {
        let began = Instant::now();
        let mut tries = 0;
        while began.elapsed() < METADATA_WITHIN {
            tries += 1;
            match timeout(METADATA_TRY, ask()).await {
                Ok(Ok(text)) if will_do(&text) => {
                    println!("the host service answered in {} ms, at try {tries}", began.elapsed().as_millis());
                    return Some(text);
                }
                // It answers, and not yet with that.
                Ok(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                Err(_) => {}
            }
        }
        eprintln!("the host service did not answer in {} ms and {tries} tries", began.elapsed().as_millis());
        None
    }

    async fn ask() -> std::io::Result<String> {
        let mut stream = TcpStream::connect(METADATA).await?;
        stream.write_all(b"GET /sandbar/exit HTTP/1.1\r\nHost: sandbar\r\nConnection: close\r\n\r\n").await?;
        let mut answer = String::new();
        stream.take(262_144).read_to_string(&mut answer).await?;
        match answer.split_once("\r\n\r\n") {
            Some((head, body)) if head.starts_with("HTTP/1.1 200 ") => Ok(body.to_owned()),
            _ => Err(std::io::Error::other("the host service refused")),
        }
    }

    /// Has the kernel turn what the text says, and nothing else.
    fn turn(text: &str) -> Result<(), Box<dyn Error>> {
        let turns = Turns::read(text).ok_or("the host service said what cannot be read")?;
        let kernel = socket_with(AddressFamily::NETLINK, SocketType::RAW, SocketFlags::CLOEXEC, Some(NETFILTER))?;
        set_socket_timeout(&kernel, Timeout::Recv, Some(Duration::from_secs(1)))?;
        bind(&kernel, &SocketAddrNetlink::new(0, 0))?;
        let tell = |said: &[u8], count: u32| -> Result<(), Box<dyn Error>> {
            sendto(&kernel, said, SendFlags::empty(), &SocketAddrNetlink::new(0, 0))?;
            let (mut read, mut left) = (vec![0; 65_536], count);
            while left > 0 {
                let (length, _) = recv(&kernel, &mut read[..], RecvFlags::empty())?;
                for (number, error) in say::answers(&read[..length]) {
                    if error != 0 {
                        let error = std::io::Error::from_raw_os_error(-error);
                        return Err(format!("the kernel refused message {number}: {error}").into());
                    }
                    left = left.saturating_sub(1);
                }
            }
            Ok(())
        };
        if text.is_empty() {
            // As it is with nearly every sandbox. Taking a table away takes the kernel some milliseconds.
            if tell(&say::is_there(), 1).is_err() {
                return Ok(());
            }
            let (said, count) = say::replace(None, SERVICE);
            return tell(&said, count);
        }
        let routes = std::fs::read_to_string("/proc/net/route")?;
        let device = way_out(&routes).ok_or("there is no way out")?;
        let (said, count) = say::replace(Some((&turns, device)), SERVICE);
        tell(&said, count)
    }

    pub async fn turns() -> Result<(), Box<dyn Error>> {
        let text = std::env::args().nth(2).ok_or("say what to turn")?;
        turn(&text)?;
        // The host service goes by the machine's labels, which its worker may learn of a moment from now.
        told(|known| known == text).await.map(drop).ok_or_else(|| "the host service goes by other rules".into())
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
        Some("turns") => service::turns().await,
        _ => Err("usage: sandbar-guest hold | listens PORT | serve SOCKET | turns TEXT".into()),
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("sandbar-guest runs inside a virtax machine, which is Linux");
    std::process::exit(2);
}
