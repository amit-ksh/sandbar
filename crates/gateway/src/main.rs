//! `sandbard`: E2B's sandbox API, served from a virtax cluster.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use sandbar_core::Keyring;
use sandbar_gateway::api::{self, Api};
use sandbar_gateway::cluster::Build;
use sandbar_gateway::on_virtax::OnVirtax;
use sandbar_gateway::proxy::Proxy;
use sandbar_gateway::sandboxes::Sandboxes;
use sandbar_gateway::server::Front;
use sandbar_gateway::tls;
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type Failure = Box<dyn std::error::Error + Send + Sync>;

const RECONCILE: Duration = Duration::from_secs(15);
const SWEEP: Duration = Duration::from_secs(300);

/// E2B's sandbox API, served from a virtax cluster. The cluster is the one `VIRTAX_API` and `VIRTAX_API_KEY` name.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    does: Does,
}

#[derive(Subcommand)]
enum Does {
    /// Serve the API and every sandbox's URLs
    Serve(Serve),
    /// Make a template from an OCI image
    Template(Template),
}

#[derive(Args)]
struct Serve {
    /// Where to serve HTTP
    #[arg(long, env = "SANDBAR_LISTEN", default_value = "127.0.0.1:3000")]
    listen: SocketAddr,
    /// Where to serve HTTPS, with --certificate and --key
    #[arg(long, env = "SANDBAR_LISTEN_TLS", requires_all = ["certificate", "key"])]
    listen_tls: Option<SocketAddr>,
    /// A PEM file with a certificate for DOMAIN and *.DOMAIN
    #[arg(long, env = "SANDBAR_CERTIFICATE")]
    certificate: Option<PathBuf>,
    /// The certificate's key, as a PEM file
    #[arg(long, env = "SANDBAR_KEY")]
    key: Option<PathBuf>,
    /// Sandboxes are at PORT-ID.DOMAIN
    #[arg(long, env = "SANDBAR_DOMAIN")]
    domain: String,
    /// The key a caller of the API shows
    #[arg(long, env = "SANDBAR_API_KEY", hide_env_values = true)]
    api_key: String,
    /// The secret every sandbox's tokens come from, at least 32 bytes. Another one locks callers out of the sandboxes
    /// there are until each is woken or connected to again
    #[arg(long, env = "SANDBAR_SECRET", hide_env_values = true)]
    secret: String,
}

#[derive(Args)]
struct Template {
    /// What sandboxes ask for it by
    name: String,
    /// The image, as in docker.io/library/python:3.13
    image: String,
    #[arg(long, default_value_t = 2)]
    cpus: u32,
    #[arg(long, default_value_t = 512)]
    memory_mb: u64,
    /// Grow the disk to this. The image's own size when it is not said
    #[arg(long, default_value_t = 0)]
    disk_mb: u64,
    /// The port its command answers on once it is ready
    #[arg(long)]
    ready_port: Option<u16>,
    /// What runs in it, after `--`. The image's own command is not run
    #[arg(last = true)]
    start: Vec<String>,
}

#[tokio::main]
async fn main() -> Result<(), Failure> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).init();
    let does = Cli::parse().does;
    let cluster = Arc::new(OnVirtax::new(virtax::Client::from_env().await?));
    match does {
        Does::Serve(serve) => run(cluster, serve).await,
        Does::Template(template) => {
            // It gives no sandbox a token, so any secret does.
            let sandboxes = Sandboxes::new(cluster, Keyring::new([0; 32])?);
            let build = Build {
                image: template.image,
                cpus: template.cpus,
                memory_mb: template.memory_mb,
                disk_mb: template.disk_mb,
                start: template.start,
                ready_port: template.ready_port,
            };
            println!("{}", sandboxes.build(template.name, build).await?);
            Ok(())
        }
    }
}

async fn run(cluster: Arc<OnVirtax>, serve: Serve) -> Result<(), Failure> {
    let sandboxes = Sandboxes::new(cluster, Keyring::new(serve.secret)?);
    let found = sandboxes.recover().await?;
    tracing::info!(found, "sandboxes taken over");
    let domain = serve.domain.trim_matches('.').to_ascii_lowercase();
    let proxy = Arc::new(Proxy::new(Arc::clone(&sandboxes), domain.clone())?);
    let api = api::router(Arc::new(Api { sandboxes: Arc::clone(&sandboxes), domain, key: serve.api_key }));
    let front = Arc::new(Front { api, proxy: Arc::clone(&proxy) });

    let mut tasks = JoinSet::new();
    let listener = TcpListener::bind(serve.listen).await?;
    tracing::info!(at = %serve.listen, "HTTP");
    tasks.spawn(Arc::clone(&front).listen(listener, None));
    if let (Some(at), Some(certificate), Some(key)) = (serve.listen_tls, serve.certificate, serve.key) {
        let tls = tls::from_files(&certificate, &key)?;
        let listener = TcpListener::bind(at).await?;
        tracing::info!(%at, "HTTPS");
        tasks.spawn(front.listen(listener, Some(tls)));
    }
    tasks.spawn(Arc::clone(&sandboxes).reap());
    tasks.spawn(proxy.tidy());
    let reconciled = Arc::clone(&sandboxes);
    tasks.spawn(async move {
        loop {
            tokio::time::sleep(RECONCILE).await;
            if let Err(error) = reconciled.reconcile().await {
                tracing::warn!(%error, "the cluster was not compared with");
            }
        }
    });
    tasks.spawn(async move {
        loop {
            match sandboxes.sweep().await {
                Ok(0) => {}
                Ok(swept) => tracing::info!(swept, "left behind, and removed"),
                Err(error) => tracing::warn!(%error, "nothing was swept"),
            }
            tokio::time::sleep(SWEEP).await;
        }
    });
    // None of them ends by itself. The sandboxes stay as they are, and the next gateway takes them over.
    tokio::select! {
        ended = tasks.join_next() => Err(format!("a task of the gateway ended: {ended:?}").into()),
        stopped = tokio::signal::ctrl_c() => Ok(stopped?),
    }
}
