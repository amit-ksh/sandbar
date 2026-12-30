//! One address for all of it: the API and every sandbox, told apart by the name a request is for.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, Response};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use crate::proxy::Proxy;

const HANDSHAKE: Duration = Duration::from_secs(10);
/// Each command that runs in a sandbox is a stream that stays open, all on one connection of the SDK's.
const STREAMS: u32 = 1_000;

/// Whether a request came over TLS, for an answer that has to name this server.
#[derive(Clone, Copy, Debug)]
pub struct Secure(pub bool);

fn with(mut request: Request<Body>, secure: Secure) -> Request<Body> {
    request.extensions_mut().insert(secure);
    request
}

pub struct Front {
    pub api: Router,
    pub proxy: Arc<Proxy>,
}

impl Front {
    pub async fn answer(&self, request: Request<Body>, from: SocketAddr, secure: bool) -> Response<Body> {
        match self.proxy.target(&request) {
            Some(target) => self.proxy.forward(target, request, from, secure).await,
            None => match self.api.clone().oneshot(with(request, Secure(secure))).await {
                Ok(answer) => answer,
                Err(never) => match never {},
            },
        }
    }

    async fn connection(
        self: Arc<Self>,
        stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
        from: SocketAddr,
        secure: bool,
    ) {
        let service = service_fn(move |request: Request<Incoming>| {
            let this = Arc::clone(&self);
            async move { Ok::<_, Infallible>(this.answer(request.map(Body::new), from, secure).await) }
        });
        let mut server = auto::Builder::new(TokioExecutor::new());
        server.http1().timer(TokioTimer::new());
        server.http2().timer(TokioTimer::new()).max_concurrent_streams(STREAMS).adaptive_window(true);
        if let Err(error) = server.serve_connection_with_upgrades(TokioIo::new(stream), service).await {
            tracing::debug!(%from, %error, "a connection ended");
        }
    }

    pub async fn listen(self: Arc<Self>, listener: TcpListener, tls: Option<TlsAcceptor>) {
        loop {
            let (stream, from) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    // Out of files, mostly. Those that end give theirs back.
                    tracing::warn!(%error, "a connection was not taken");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let (this, tls) = (Arc::clone(&self), tls.clone());
            tokio::spawn(async move {
                match tls {
                    None => this.connection(stream, from, false).await,
                    Some(tls) => match tokio::time::timeout(HANDSHAKE, tls.accept(stream)).await {
                        Ok(Ok(stream)) => this.connection(stream, from, true).await,
                        Ok(Err(error)) => tracing::debug!(%from, %error, "no TLS"),
                        Err(_) => tracing::debug!(%from, "no TLS in time"),
                    },
                }
            });
        }
    }
}
