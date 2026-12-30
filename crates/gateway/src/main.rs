//! `sandbard`: E2B's sandbox API, served from a virtax cluster.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use sandbar_core::Keyring;
use sandbar_gateway::api::{self, Api};
use sandbar_gateway::files::Files;
use sandbar_gateway::on_virtax::{AGENT, OnVirtax};
use sandbar_gateway::proxy::Proxy;
use sandbar_gateway::sandboxes::Sandboxes;
use sandbar_gateway::server::Front;
use sandbar_gateway::templates::{From, Recipe, Size, State, Templates};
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
    /// Where the files of template builds are kept between their upload and their step. They may go at any time
    #[arg(long, env = "SANDBAR_FILES", default_value = "/var/lib/sandbar/files")]
    files: PathBuf,
}

#[derive(Args)]
struct Template {
    /// What sandboxes ask for it by: NAME, or NAME:TAG
    name: String,
    /// The image, as in docker.io/library/python:3.13. It needs a shell
    image: String,
    #[arg(long, default_value_t = 2)]
    cpus: u32,
    #[arg(long, default_value_t = 512)]
    memory_mb: u64,
    /// The least its disk has
    #[arg(long, default_value_t = 10_240)]
    disk_mb: u64,
    /// The port its command answers on once it is ready
    #[arg(long, conflicts_with = "ready")]
    ready_port: Option<u16>,
    /// A shell command that succeeds once it is ready
    #[arg(long)]
    ready: Option<String>,
    /// Fetch and boot the image again, though that was done before
    #[arg(long)]
    force: bool,
    /// What runs in it, after `--`. The image's own command is not run
    #[arg(last = true)]
    start: Vec<String>,
}

/// An argument as a shell reads it back.
fn quoted(argument: &str) -> String {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-_./:=,@%+".contains(&byte);
    if !argument.is_empty() && argument.bytes().all(plain) {
        return argument.to_owned();
    }
    format!("'{}'", argument.replace('\'', r"'\''"))
}

async fn template(cluster: Arc<OnVirtax>, asked: Template) -> Result<String, Failure> {
    let templates = Templates::new(cluster, Files::new(std::env::temp_dir()));
    let size = Size { cpus: asked.cpus, memory_mb: asked.memory_mb, disk_mb: asked.disk_mb };
    let start = asked.start.iter().map(|argument| quoted(argument)).collect::<Vec<_>>().join(" ");
    let recipe = Recipe {
        from: From::Image(asked.image, None),
        force: asked.force,
        steps: Vec::new(),
        start: Some(start).filter(|start| !start.is_empty()),
        ready: asked.ready_port.map(|port| format!("{AGENT} listens {port}")).or(asked.ready),
    };
    let job = templates.ask(&asked.name, &[], size).await?;
    let ended = templates.start(Arc::clone(&job), recipe)?.await;
    job.log.entries(|entries| entries.iter().for_each(|entry| eprintln!("{:>8}  {}", entry.step, entry.message)));
    ended?;
    match job.state() {
        State::Ready => Ok(job.template.clone()),
        State::Failed(step, why) => Err(format!("{step}: {why}").into()),
        state => Err(format!("it ended as {state:?}").into()),
    }
}

#[tokio::main]
async fn main() -> Result<(), Failure> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).init();
    let does = Cli::parse().does;
    let cluster = Arc::new(OnVirtax::new(virtax::Client::from_env().await?));
    match does {
        Does::Serve(serve) => run(cluster, serve).await,
        Does::Template(asked) => {
            println!("{}", template(cluster, asked).await?);
            Ok(())
        }
    }
}

async fn run(cluster: Arc<OnVirtax>, serve: Serve) -> Result<(), Failure> {
    let templates = Templates::new(cluster.clone(), Files::new(serve.files));
    let sandboxes = Sandboxes::new(cluster, Keyring::new(serve.secret)?);
    let found = sandboxes.recover().await?;
    tracing::info!(found, "sandboxes taken over");
    let domain = serve.domain.trim_matches('.').to_ascii_lowercase();
    let proxy = Arc::new(Proxy::new(Arc::clone(&sandboxes), domain.clone())?);
    let api = api::router(Arc::new(Api {
        sandboxes: Arc::clone(&sandboxes),
        templates: Arc::clone(&templates),
        domain,
        key: serve.api_key,
    }));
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
        // Often at first: what the gateway before this one had asked for may still come.
        let mut wait = Duration::from_secs(1);
        loop {
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(RECONCILE);
            match reconciled.reconcile().await {
                Ok(0) => {}
                Ok(news) => tracing::info!(news, "the cluster was changed by somebody else"),
                Err(error) => tracing::warn!(%error, "the cluster was not compared with"),
            }
        }
    });
    tasks.spawn(async move {
        loop {
            for swept in [sandboxes.sweep().await, templates.sweep().await] {
                match swept {
                    Ok(0) => {}
                    Ok(swept) => tracing::info!(swept, "left behind, and removed"),
                    Err(error) => tracing::warn!(%error, "nothing was swept"),
                }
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
