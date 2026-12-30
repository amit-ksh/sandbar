//! E2B's sandbox API, served from a virtax cluster.
//!
//! * [`api`] is E2B's control API, and [`proxy`] the way into sandboxes; [`server`] tells the two apart.
//! * [`sandboxes`] is the life of a sandbox, over the few things [`cluster`] asks of a cluster.
//! * [`templates`] builds what sandboxes start from, out of [`steps`] that run in a machine through [`process`].
//! * [`on_virtax`] is that cluster.

pub mod api;
pub mod clock;
pub mod cluster;
pub mod envd;
pub mod files;
pub mod on_virtax;
pub mod process;
pub mod proxy;
pub mod sandboxes;
pub mod server;
pub mod steps;
pub mod template_api;
pub mod templates;
pub mod tls;
pub mod tunnel;
