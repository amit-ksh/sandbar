//! `sandbar-metadata`: a worker starts it with `--listen=ADDRESS --config=FILE --worker=SOCKET`.

#[cfg(unix)]
mod worker {
    use std::net::IpAddr;

    use hyper_util::rt::TokioIo;
    use sandbar_metadata::{Caller, Unknown, WhoIs};
    use tokio::net::UnixStream;
    use tonic::transport::{Channel, Endpoint, Uri};
    use virtax_cluster_proto::WhoIsRequest;
    use virtax_cluster_proto::hosted_client::HostedClient;

    pub struct Worker(HostedClient<Channel>);

    impl Worker {
        /// Connects when it is first asked, and again whenever the worker has restarted: a host service outlives it.
        pub fn at(socket: String) -> Self {
            let connect = tower::service_fn(move |_: Uri| {
                let socket = socket.clone();
                async move { UnixStream::connect(socket).await.map(TokioIo::new) }
            });
            // The address is never looked up: the connector goes to the socket whatever it says.
            let channel = Endpoint::from_static("http://worker").connect_with_connector_lazy(connect);
            Self(HostedClient::new(channel))
        }
    }

    impl WhoIs for Worker {
        async fn who_is(&self, address: IpAddr) -> Result<Caller, Unknown> {
            let request = WhoIsRequest { address: address.to_string() };
            match self.0.clone().who_is(request).await {
                Ok(placed) => {
                    let placed = placed.into_inner();
                    Ok(Caller { machine: placed.id, labels: placed.labels.into_iter().collect() })
                }
                Err(status) if status.code() == tonic::Code::NotFound => Err(Unknown::Nobody),
                Err(status) => Err(Unknown::NoAnswer(status.message().to_owned())),
            }
        }
    }
}

#[cfg(unix)]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::net::{IpAddr, SocketAddr};

    tracing_subscriber::fmt().with_ansi(false).init();
    let given = |name: &str| std::env::args().find_map(|given| given.strip_prefix(name).map(str::to_owned));
    let listen: IpAddr = given("--listen=").ok_or("no --listen=")?.parse()?;
    let socket = given("--worker=").ok_or("no --worker=")?;
    let listener = tokio::net::TcpListener::bind((listen, 80)).await?;
    tracing::info!(%listen, "the metadata service answers");
    let service = sandbar_metadata::router(worker::Worker::at(socket));
    axum::serve(listener, service.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}

#[cfg(not(unix))]
fn main() {
    eprintln!("sandbar-metadata runs on a virtax worker, which is Linux");
    std::process::exit(2);
}
