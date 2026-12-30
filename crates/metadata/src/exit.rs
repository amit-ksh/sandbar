//! The way out of a sandbox for what it may reach by name.
//!
//! virtax denies such a sandbox the addresses, whatever goes on inside it. What it sends to them on ports 80 and 443 is
//! turned here by rules in its own kernel. The name is read off the connection, from the `Host` of a request or the SNI
//! of a TLS hello, and held against the sandbox's labels, which it cannot change. Then it is looked up here: the address
//! the sandbox meant to reach is never asked for, so a name cannot be used to get to another's address.
//!
//! This runs on the worker, whose network reaches more than a sandbox may. So it goes to public addresses alone, and
//! never to one of the worker's own.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::io::{Error, ErrorKind, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustls::server::Acceptor;
use sandbar_core::egress::{Block, HTTP, HTTPS, Refused};
use sandbar_core::{Exit, record};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::time::timeout;

use crate::{Caller, Unknown, WhoIs};

/// How long a caller has to say where it wants to go, and the other side to answer.
const PATIENCE: Duration = Duration::from_secs(10);
/// How often an open connection is held against the rules again, which may have changed.
const AGAIN: Duration = if cfg!(test) { Duration::from_millis(50) } else { Duration::from_secs(10) };
/// The most connections of one machine. The program serves all of the worker's, so none may use it up.
const MOST: usize = 1024;
/// The most that is read before a name is found: a hello or a request's head is far smaller.
const LONGEST: usize = 65_536;

/// What the machine's labels let out by name.
pub(crate) fn of(caller: &Caller) -> std::result::Result<Option<Exit>, String> {
    let (network, internet) = record::network(&caller.labels).map_err(|error| error.to_string())?;
    Exit::plan(&network, internet).map_err(|error| error.to_string())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Speaks {
    Http,
    Tls,
}

/// A name, once enough has been read to know that there is one or none.
type Named = Option<Option<String>>;

impl Speaks {
    fn port(self) -> u16 {
        match self {
            Self::Http => HTTP.0,
            Self::Tls => HTTPS.0,
        }
    }

    fn name(self, read: &[u8]) -> Named {
        match self {
            Self::Http => host(read),
            Self::Tls => server_name(read),
        }
    }

    /// What tells the caller no in a way its program can show.
    fn no(self, status: &str, why: &str) -> Vec<u8> {
        match self {
            Self::Http => format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{why}\n",
                why.len() + 1
            )
            .into_bytes(),
            // A fatal alert: access_denied.
            Self::Tls => vec![21, 3, 3, 0, 2, 2, 49],
        }
    }
}

fn host(read: &[u8]) -> Named {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(read) {
        Ok(httparse::Status::Partial) => return None,
        Ok(httparse::Status::Complete(_)) => {}
        Err(_) => return Some(None),
    }
    let mut hosts = request.headers.iter().filter(|header| header.name.eq_ignore_ascii_case("host"));
    // Two of them might be read as one here and as the other there.
    let (Some(host), None) = (hosts.next(), hosts.next()) else { return Some(None) };
    let host = std::str::from_utf8(host.value).ok().map(str::trim);
    Some(host.map(|host| host.rsplit_once(':').map_or(host, |(host, _)| host).to_owned()))
}

fn server_name(read: &[u8]) -> Named {
    let mut acceptor = Acceptor::default();
    let mut rest = read;
    while !rest.is_empty() {
        if acceptor.read_tls(&mut rest).is_err() {
            return Some(None);
        }
        match acceptor.accept() {
            Ok(Some(hello)) => return Some(hello.client_hello().server_name().map(str::to_owned)),
            Ok(None) => {}
            Err(_) => return Some(None),
        }
    }
    None
}

/// How the other side is reached.
pub trait Way: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Send + Unpin;

    fn to(&self, name: &str, port: u16) -> impl Future<Output = Result<Self::Stream>> + Send;
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Public addresses that are not for sandboxes, such as those of the cluster's other servers.
    never: Vec<String>,
}

impl Config {
    /// Reads what the worker wrote. That is `null` for a service the cluster's configuration says nothing more of.
    pub fn read(text: &str) -> serde_json::Result<Self> {
        serde_json::from_str::<Option<Self>>(text).map(Option::unwrap_or_default)
    }
}

pub struct World {
    never: Vec<Block>,
}

impl World {
    pub fn new(config: &Config) -> std::result::Result<Self, Refused> {
        Ok(Self { never: config.never.iter().map(|text| text.parse()).collect::<std::result::Result<_, _>>()? })
    }

    fn may(&self, address: Ipv4Addr) -> bool {
        // An address can be bound to when it is one of this host's.
        public(address)
            && !self.never.iter().any(|block| block.holds(address))
            && UdpSocket::bind((address, 0)).is_err()
    }
}

fn public(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !(address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_documentation()
        || matches!((a, b, c), (0 | 240.., ..) | (100, 64..=127, _) | (192, 0, 0) | (192, 88, 99) | (198, 18 | 19, _)))
}

impl Way for World {
    type Stream = TcpStream;

    async fn to(&self, name: &str, port: u16) -> Result<TcpStream> {
        let mut last = Error::new(ErrorKind::NotFound, "it has no address that is open to sandboxes");
        for address in lookup_host((name, port)).await? {
            // A sandbox has no IPv6 either.
            let SocketAddr::V4(address) = address else { continue };
            if !self.may(*address.ip()) {
                continue;
            }
            match timeout(PATIENCE, TcpStream::connect(address)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(error)) => last = error,
                Err(_) => last = ErrorKind::TimedOut.into(),
            }
        }
        Err(last)
    }
}

pub struct Exits<W, D> {
    worker: Arc<W>,
    way: D,
    /// How many connections each machine has.
    open: Mutex<HashMap<String, usize>>,
}

/// One connection of a machine's, for as long as it is there.
struct Counted<'a>(&'a Mutex<HashMap<String, usize>>, String);

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        let mut open = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Entry::Occupied(mut entry) = open.entry(std::mem::take(&mut self.1)) {
            *entry.get_mut() -= 1;
            if *entry.get() == 0 {
                entry.remove();
            }
        }
    }
}

impl<W: WhoIs, D: Way> Exits<W, D> {
    pub fn new(worker: Arc<W>, way: D) -> Arc<Self> {
        Arc::new(Self { worker, way, open: Mutex::default() })
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener, speaks: Speaks) {
        loop {
            match listener.accept().await {
                Ok((stream, from)) => {
                    let this = Arc::clone(&self);
                    tokio::spawn(async move { this.one(stream, from.ip().to_canonical(), speaks).await });
                }
                Err(error) => {
                    tracing::warn!(%error, "no connection was taken");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    fn count(&self, machine: &str) -> Option<Counted<'_>> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let count = open.entry(machine.to_owned()).or_default();
        (*count < MOST).then(|| {
            *count += 1;
            Counted(&self.open, machine.to_owned())
        })
    }

    async fn one(&self, mut stream: TcpStream, from: IpAddr, speaks: Speaks) {
        let caller = match self.worker.who_is(from).await {
            Ok(caller) => caller,
            Err(unknown) => return tracing::debug!(%from, ?unknown, "a connection of nobody's"),
        };
        let Some(_counted) = self.count(&caller.machine) else {
            return tracing::warn!(machine = caller.machine, "it has {MOST} connections out and gets no more");
        };
        let Ok(Ok((name, read))) = timeout(PATIENCE, named(&mut stream, speaks)).await else { return };
        let lets = |caller: &Caller, name: &str| of(caller).ok().flatten().is_some_and(|exit| exit.lets(name));
        let name = match name {
            Some(name) if lets(&caller, &name) => name,
            name => {
                let why = format!("This sandbox may not reach {}", name.as_deref().unwrap_or("what gives no name"));
                return refuse(stream, &speaks.no("403 Forbidden", &why)).await;
            }
        };
        let mut to = match self.way.to(&name, speaks.port()).await {
            Ok(to) => to,
            Err(error) => {
                tracing::debug!(machine = caller.machine, name, %error, "a name was not reached");
                let why = format!("{name} was not reached: {error}");
                return refuse(stream, &speaks.no("502 Bad Gateway", &why)).await;
            }
        };
        if to.write_all(&read).await.is_err() {
            return;
        }
        let still = async {
            loop {
                tokio::time::sleep(AGAIN).await;
                match self.worker.who_is(from).await {
                    Ok(now) if now.machine == caller.machine && lets(&now, &name) => {}
                    // It restarts, and will answer again.
                    Err(Unknown::NoAnswer(_)) => {}
                    _ => return,
                }
            }
        };
        tokio::select! {
            _ = copy_bidirectional(&mut stream, &mut to) => {}
            () = still => tracing::debug!(machine = caller.machine, name, "a connection is not allowed any more"),
        }
    }
}

/// The name a connection is for, and all that was read of it.
async fn named(stream: &mut TcpStream, speaks: Speaks) -> Result<(Option<String>, Vec<u8>)> {
    let mut read = Vec::with_capacity(2_048);
    loop {
        if stream.read_buf(&mut read).await? == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        if let Some(name) = speaks.name(&read) {
            return Ok((name, read));
        }
        if read.len() >= LONGEST {
            return Ok((None, read));
        }
    }
}

async fn refuse(mut stream: TcpStream, no: &[u8]) {
    let _ = stream.write_all(no).await;
    let _ = stream.shutdown().await;
}

#[cfg(test)]
mod tests {
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection, RootCertStore};
    use sandbar_core::Labels;

    use super::*;

    /// What a client sends first.
    #[allow(deprecated)]
    fn hello(name: &str) -> Vec<u8> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap();
        let config = config.with_root_certificates(RootCertStore::empty()).with_no_client_auth();
        let name = ServerName::try_from(name.to_owned()).unwrap();
        let mut sent = Vec::new();
        ClientConnection::new(Arc::new(config), name).unwrap().write_tls(&mut sent).unwrap();
        sent
    }

    #[test]
    fn a_name_is_known_once_all_that_says_it_is_there() {
        let request = b"GET / HTTP/1.1\r\nAccept: */*\r\nhOsT: Example.com:80\r\n\r\n".to_vec();
        for (speaks, sent, name) in
            [(Speaks::Http, request, "Example.com"), (Speaks::Tls, hello("example.com"), "example.com")]
        {
            for cut in 0..sent.len() {
                assert_eq!(speaks.name(&sent[..cut]), None, "{speaks:?} {cut}");
            }
            assert_eq!(speaks.name(&sent), Some(Some(name.to_owned())));
        }
    }

    #[test]
    fn what_gives_no_name_or_two_has_none() {
        for request in ["GET / HTTP/1.0\r\n\r\n", "GET / HTTP/1.1\r\nHost: a.b\r\nHost: c.d\r\n\r\n", "\u{1}\u{2}\r\n"]
        {
            assert_eq!(Speaks::Http.name(request.as_bytes()), Some(None), "{request:?}");
        }
        assert_eq!(Speaks::Tls.name(&hello("1.1.1.1")), Some(None));
        assert_eq!(Speaks::Tls.name(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"), Some(None));
    }

    #[test]
    fn no_name_leads_into_the_workers_own_network() {
        let world = World::new(&Config { never: vec!["9.9.9.0/24".to_owned()] }).unwrap();
        for inside in [
            "10.255.255.249",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "9.9.9.9",
        ] {
            assert!(!world.may(inside.parse().unwrap()), "{inside}");
        }
        assert!(world.may("1.1.1.1".parse().unwrap()));
        assert!(World::new(&Config { never: vec!["x".to_owned()] }).is_err());
    }

    #[test]
    fn a_service_without_a_configuration_has_the_usual_one() {
        for text in ["null", "{}"] {
            assert!(Config::read(text).unwrap().never.is_empty(), "{text}");
        }
        assert_eq!(Config::read(r#"{"never":["9.9.9.9"]}"#).unwrap().never, ["9.9.9.9"]);
        assert!(Config::read(r#"{"nevr":[]}"#).is_err());
    }

    /// A worker with one machine, at the loopback address, whose rules can be changed.
    struct Worker(Mutex<Labels>);

    impl WhoIs for Worker {
        async fn who_is(&self, _: IpAddr) -> std::result::Result<Caller, Unknown> {
            Ok(Caller { machine: "mch_a".to_owned(), labels: self.0.lock().unwrap().clone() })
        }
    }

    /// Everything is one server, which says what it was sent.
    struct Echo(SocketAddr);

    impl Way for Echo {
        type Stream = TcpStream;

        async fn to(&self, name: &str, port: u16) -> Result<TcpStream> {
            if name == "gone.example.com" {
                return Err(ErrorKind::ConnectionRefused.into());
            }
            let mut stream = TcpStream::connect(self.0).await?;
            stream.write_all(format!("{name}:{port} ").as_bytes()).await?;
            Ok(stream)
        }
    }

    fn rules(names: &str) -> Labels {
        let network = format!(r#"{{"allowOut":[{names}],"denyOut":["0.0.0.0/0"]}}"#);
        Labels::from([("sandbar.network.00".to_owned(), network)])
    }

    async fn exits(names: &str) -> (Arc<Exits<Worker, Echo>>, SocketAddr, SocketAddr) {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let way = Echo(echo.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let (mut read, mut write) = stream.split();
                    tokio::io::copy(&mut read, &mut write).await
                });
            }
        });
        let exits = Exits::new(Arc::new(Worker(Mutex::new(rules(names)))), way);
        let (http, tls) =
            (TcpListener::bind("127.0.0.1:0").await.unwrap(), TcpListener::bind("127.0.0.1:0").await.unwrap());
        let at = (http.local_addr().unwrap(), tls.local_addr().unwrap());
        tokio::spawn(Arc::clone(&exits).serve(http, Speaks::Http));
        tokio::spawn(Arc::clone(&exits).serve(tls, Speaks::Tls));
        (exits, at.0, at.1)
    }

    async fn sent(to: SocketAddr, what: &[u8]) -> Vec<u8> {
        let mut stream = TcpStream::connect(to).await.unwrap();
        stream.write_all(what).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut told = Vec::new();
        stream.read_to_end(&mut told).await.unwrap();
        told
    }

    #[tokio::test]
    async fn a_name_that_is_allowed_is_reached_and_no_other() {
        let (exits, http, tls) = exits(r#""*.example.com""#).await;
        let request = |host: &str| format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes();
        let through = request("a.example.com");
        assert_eq!(sent(http, &through).await, [b"a.example.com:80 ", &through[..]].concat());
        let through = hello("b.example.com");
        assert_eq!(sent(tls, &through).await, [b"b.example.com:443 ", &through[..]].concat());
        for (host, status) in [("example.org", "403 "), ("8.8.8.8", "403 "), ("gone.example.com", "502 ")] {
            let told = String::from_utf8(sent(http, &request(host)).await).unwrap();
            assert!(told.starts_with(&format!("HTTP/1.1 {status}")), "{told}");
        }
        for name in ["example.org", "8.8.8.8", "gone.example.com"] {
            assert_eq!(sent(tls, &hello(name)).await, [21, 3, 3, 0, 2, 2, 49]);
        }
        // Without rules by name there is no way out here at all.
        *exits.worker.0.lock().unwrap() = Labels::new();
        assert!(sent(http, &request("a.example.com")).await.starts_with(b"HTTP/1.1 403 "));
        for _ in 0..100 {
            if exits.open.lock().unwrap().is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("connections that ended are still counted");
    }

    #[tokio::test]
    async fn a_machine_has_so_many_connections_and_no_more() {
        let (exits, ..) = exits("").await;
        let mut held: Vec<_> = (0..MOST).map(|_| exits.count("mch_a").unwrap()).collect();
        assert!(exits.count("mch_a").is_none());
        assert!(exits.count("mch_b").is_some());
        held.pop();
        assert!(exits.count("mch_a").is_some());
    }

    #[tokio::test]
    async fn a_name_that_is_taken_away_ends_its_connections() {
        let (exits, http, _) = exits(r#""example.com""#).await;
        let mut stream = TcpStream::connect(http).await.unwrap();
        stream.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").await.unwrap();
        let mut first = [0; 15];
        stream.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"example.com:80 ");
        *exits.worker.0.lock().unwrap() = rules(r#""example.org""#);
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest).await;
        assert!(rest.ends_with(b"\r\n\r\n"));
    }
}
