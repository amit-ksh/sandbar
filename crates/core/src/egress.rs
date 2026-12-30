//! E2B's network configuration as virtax's egress rules.
//!
//! E2B: what is allowed wins over what is denied, and what neither names is allowed. virtax: rules are tried in order,
//! the first that matches decides, and what none matches may leave. So every allow goes first, then every deny.
//!
//! Whatever cannot be enforced is refused. A rule that was dropped would let out what the caller asked to keep in.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

pub const MOST_RULES: usize = 32;
const EVERYWHERE: &str = "0.0.0.0/0";

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct NetworkConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_public_traffic: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expose_localhost_ports: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_out: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deny_out: Option<Vec<String>>,
    /// What E2B lets a sandbox reach for names when it is allowed a domain. No domain can be allowed here, so it is
    /// kept and told again, and changes nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_servers: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mask_request_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress_proxy: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub https_ports: Option<Vec<u16>>,
}

impl NetworkConfig {
    /// Whether the sandbox's URLs answer without its traffic token.
    #[must_use]
    pub fn public(&self) -> bool {
        self.allow_public_traffic.unwrap_or(true)
    }

    /// Whether what listens on its loopback alone is reached from outside.
    #[must_use]
    pub fn loopback(&self) -> bool {
        self.expose_localhost_ports.unwrap_or(true)
    }

    /// Whether a port serves HTTPS itself.
    #[must_use]
    pub fn https(&self, port: u16) -> bool {
        self.https_ports.as_ref().is_some_and(|ports| ports.contains(&port))
    }

    /// An update replaces all that is said of egress, and leaves how the sandbox is reached as it is.
    #[must_use]
    pub fn updated(self, update: Self) -> Self {
        Self {
            allow_out: update.allow_out,
            deny_out: update.deny_out,
            dns_servers: update.dns_servers,
            rules: update.rules,
            egress_proxy: update.egress_proxy,
            ..self
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Egress {
    Everything,
    Nothing,
    /// Each a verdict, true to allow, and the block it is for.
    Rules(Vec<(bool, String)>),
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Refused {
    #[error("allowOut names the domain {0}: this server enforces egress by address, and allows no domain")]
    Domain(String),
    #[error("{0} is neither an address nor a CIDR block")]
    NotABlock(String),
    #[error("{0} is not supported by this server")]
    Unsupported(&'static str),
    #[error("the network configuration needs {0} rules and a sandbox can have {MOST_RULES}")]
    TooMany(usize),
}

enum Block {
    V4(String),
    /// A sandbox has no IPv6, so nothing leaves it that way whatever is said.
    V6,
}

fn block(text: &str) -> Option<Block> {
    let (address, length) = match text.split_once('/') {
        Some((address, length)) => (address, Some(length.parse::<u8>().ok()?)),
        None => (text, None),
    };
    match address.parse::<IpAddr>().ok()? {
        IpAddr::V4(address) => {
            let length = length.unwrap_or(32);
            if length > 32 {
                return None;
            }
            // virtax takes a block by its first address.
            let mask = u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0);
            let first = std::net::Ipv4Addr::from(u32::from(address) & mask);
            Some(Block::V4(format!("{first}/{length}")))
        }
        IpAddr::V6(_) => (length.unwrap_or(128) <= 128).then_some(Block::V6),
    }
}

fn blocks(given: Option<&Vec<String>>, domains: bool) -> Result<Vec<String>, Refused> {
    let mut found = Vec::new();
    for text in given.into_iter().flatten() {
        match block(text) {
            Some(Block::V4(block)) => {
                if !found.contains(&block) {
                    found.push(block);
                }
            }
            Some(Block::V6) => {}
            None if domains && text.chars().any(|c| c.is_ascii_alphabetic()) => {
                return Err(Refused::Domain(text.clone()));
            }
            None => return Err(Refused::NotABlock(text.clone())),
        }
    }
    Ok(found)
}

impl Egress {
    pub fn plan(network: &NetworkConfig, internet: Option<bool>) -> Result<Self, Refused> {
        for (name, there) in
            [("network.rules", network.rules.is_some()), ("network.egressProxy", network.egress_proxy.is_some())]
        {
            if there {
                return Err(Refused::Unsupported(name));
            }
        }
        let allowed = blocks(network.allow_out.as_ref(), true)?;
        let mut denied = blocks(network.deny_out.as_ref(), false)?;
        if internet == Some(false) || denied.iter().any(|block| block == EVERYWHERE) {
            denied = vec![EVERYWHERE.to_owned()];
        }
        if denied.is_empty() {
            return Ok(Self::Everything);
        }
        if allowed.is_empty() && denied == [EVERYWHERE] {
            return Ok(Self::Nothing);
        }
        let rules: Vec<(bool, String)> = allowed
            .into_iter()
            .map(|block| (true, block))
            .chain(denied.into_iter().map(|block| (false, block)))
            .collect();
        if rules.len() > MOST_RULES {
            return Err(Refused::TooMany(rules.len()));
        }
        Ok(Self::Rules(rules))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(allow: &[&str], deny: &[&str]) -> NetworkConfig {
        let given = |list: &[&str]| Some(list.iter().map(|text| (*text).to_owned()).collect());
        NetworkConfig { allow_out: given(allow), deny_out: given(deny), ..NetworkConfig::default() }
    }

    /// What virtax decides for an address, by its own rule: the first match, or else out it goes.
    fn leaves(egress: &Egress, to: &str) -> bool {
        let to = u32::from(to.parse::<std::net::Ipv4Addr>().unwrap());
        match egress {
            Egress::Everything => true,
            Egress::Nothing => false,
            Egress::Rules(rules) => rules
                .iter()
                .find(|(_, block)| {
                    let (first, length) = block.split_once('/').unwrap();
                    let first = u32::from(first.parse::<std::net::Ipv4Addr>().unwrap());
                    let mask = u32::MAX.checked_shl(32 - length.parse::<u32>().unwrap()).unwrap_or(0);
                    to & mask == first
                })
                .is_none_or(|(allow, _)| *allow),
        }
    }

    #[test]
    fn nothing_said_lets_everything_out() {
        assert_eq!(Egress::plan(&NetworkConfig::default(), None), Ok(Egress::Everything));
        assert_eq!(Egress::plan(&NetworkConfig::default(), Some(true)), Ok(Egress::Everything));
        assert_eq!(Egress::plan(&network(&["1.1.1.1"], &[]), None), Ok(Egress::Everything));
    }

    #[test]
    fn no_internet_lets_nothing_out() {
        assert_eq!(Egress::plan(&NetworkConfig::default(), Some(false)), Ok(Egress::Nothing));
        assert_eq!(Egress::plan(&network(&[], &["0.0.0.0/0"]), None), Ok(Egress::Nothing));
        assert_eq!(Egress::plan(&network(&[], &["8.8.8.8", "0.0.0.0/0"]), None), Ok(Egress::Nothing));
    }

    #[test]
    fn what_is_allowed_wins_over_what_is_denied() {
        let plan = Egress::plan(&network(&["1.1.1.1", "8.8.0.0/16"], &["0.0.0.0/0"]), None).unwrap();
        for (to, out) in [("1.1.1.1", true), ("8.8.8.8", true), ("1.1.1.2", false), ("9.9.9.9", false)] {
            assert_eq!(leaves(&plan, to), out, "{to}");
        }
        let plan = Egress::plan(&network(&["8.8.8.8"], &["8.8.8.0/24"]), None).unwrap();
        for (to, out) in [("8.8.8.8", true), ("8.8.8.9", false), ("1.1.1.1", true)] {
            assert_eq!(leaves(&plan, to), out, "{to}");
        }
    }

    #[test]
    fn a_block_is_written_by_its_first_address() {
        let plan = Egress::plan(&network(&[], &["10.1.2.3/8"]), None).unwrap();
        assert_eq!(plan, Egress::Rules(vec![(false, "10.0.0.0/8".to_owned())]));
    }

    #[test]
    fn what_cannot_be_enforced_is_refused() {
        assert_eq!(
            Egress::plan(&network(&["*.example.com"], &["0.0.0.0/0"]), None),
            Err(Refused::Domain("*.example.com".to_owned()))
        );
        for text in ["example.com", "1.1.1.1/33", "", "1.1.1"] {
            assert_eq!(Egress::plan(&network(&[], &[text]), None), Err(Refused::NotABlock(text.to_owned())));
        }
        let changed = NetworkConfig { rules: Some(serde_json::json!({})), ..NetworkConfig::default() };
        assert_eq!(Egress::plan(&changed, None), Err(Refused::Unsupported("network.rules")));
        let many: Vec<String> = (0..33).map(|n| format!("9.9.9.{n}")).collect();
        let many = NetworkConfig { deny_out: Some(many), ..NetworkConfig::default() };
        assert_eq!(Egress::plan(&many, None), Err(Refused::TooMany(33)));
    }

    #[test]
    fn ipv6_is_never_let_out_and_never_in_the_way() {
        let plan = Egress::plan(&network(&["2606:4700::/32"], &["::/0", "8.8.8.8"]), None).unwrap();
        assert_eq!(plan, Egress::Rules(vec![(false, "8.8.8.8/32".to_owned())]));
    }
}
