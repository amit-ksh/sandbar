//! E2B's network configuration as virtax's egress rules.
//!
//! E2B: what is allowed wins over what is denied, and what neither names is allowed. virtax: rules are tried in order,
//! the first that matches decides, and what none matches may leave. So every allow goes first, then every deny.
//!
//! virtax knows addresses, and E2B lets a caller allow names too. What is allowed by name stays denied to virtax. In the
//! sandbox its connections are turned to sandbar's host service, which every machine reaches whatever its rules say.
//! That reads the name off the connection and goes there itself, or does not: see [`Exit`].
//!
//! Whatever cannot be enforced is refused. A rule that was dropped would let out what the caller asked to keep in.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

pub const MOST_RULES: usize = 32;
const DNS: u16 = 53;
/// Whom E2B lets a sandbox ask for names when it is allowed some, unless the caller says otherwise.
const NAMES_FROM: &str = "8.8.8.8";
/// The ports a name can be read on, and where the host service listens for what was sent to each.
pub const HTTP: (u16, u16) = (80, 3080);
pub const HTTPS: (u16, u16) = (443, 3443);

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
    /// Whom a sandbox may ask for names when it is allowed some. Without any it changes nothing, as with E2B.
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

/// A block of IPv4 addresses, by its first one, as virtax takes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    first: u32,
    length: u8,
}

impl Block {
    pub const EVERYWHERE: Self = Self { first: 0, length: 0 };

    fn new(address: Ipv4Addr, length: u8) -> Option<Self> {
        (length <= 32).then(|| Self { first: u32::from(address) & mask(length), length })
    }

    #[must_use]
    pub fn holds(&self, address: Ipv4Addr) -> bool {
        u32::from(address) & mask(self.length) == self.first
    }
}

fn mask(length: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0)
}

impl fmt::Display for Block {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.first), self.length)
    }
}

impl FromStr for Block {
    type Err = Refused;

    fn from_str(text: &str) -> Result<Self, Refused> {
        match said(text) {
            Some(Said::V4(block)) => Ok(block),
            _ => Err(Refused::NotABlock(text.to_owned())),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub allow: bool,
    pub to: String,
    /// The one protocol and port it is for, or all of them.
    pub only: Option<(Protocol, u16)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Egress {
    Everything,
    Nothing,
    Rules(Vec<Rule>),
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Refused {
    #[error("{0} is neither an address, a CIDR block nor a domain")]
    NotAName(String),
    #[error("{0} is neither an address nor a CIDR block")]
    NotABlock(String),
    #[error("{0} is not supported by this server")]
    Unsupported(&'static str),
    #[error("the network configuration needs {0} rules and a sandbox can have {MOST_RULES}")]
    TooMany(usize),
}

enum Said {
    V4(Block),
    /// A sandbox has no IPv6, so nothing leaves it that way whatever is said.
    V6,
}

fn said(text: &str) -> Option<Said> {
    let (address, length) = match text.split_once('/') {
        Some((address, length)) => (address, Some(length.parse::<u8>().ok()?)),
        None => (text, None),
    };
    match address.parse::<IpAddr>().ok()? {
        IpAddr::V4(address) => Block::new(address, length.unwrap_or(32)).map(Said::V4),
        IpAddr::V6(_) => (length.unwrap_or(128) <= 128).then_some(Said::V6),
    }
}

fn blocks<'a>(given: impl Iterator<Item = &'a String>) -> Result<Vec<Block>, Refused> {
    let mut found = Vec::new();
    for text in given {
        match said(text) {
            Some(Said::V4(block)) if !found.contains(&block) => found.push(block),
            Some(_) => {}
            None => return Err(Refused::NotABlock(text.clone())),
        }
    }
    Ok(found)
}

/// A domain, or `*.` and a domain for all that is below it, in small letters.
fn name(text: &str) -> Option<String> {
    let name = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
    let domain = name.strip_prefix("*.").unwrap_or(&name);
    let fits = |label: &str| {
        (1..=63).contains(&label.len()) && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    // The last label of a domain is no number, and that of an address is one.
    let last = domain.rsplit('.').next().unwrap_or_default();
    let known = domain.len() <= 253 && domain.split('.').all(fits) && last.bytes().any(|b| b.is_ascii_alphabetic());
    known.then_some(name)
}

/// What a network configuration says, read once for both that go by it.
struct Asked {
    names: Vec<String>,
    allowed: Vec<Block>,
    denied: Vec<Block>,
}

impl Asked {
    fn read(network: &NetworkConfig, internet: Option<bool>) -> Result<Self, Refused> {
        for (name, there) in
            [("network.rules", network.rules.is_some()), ("network.egressProxy", network.egress_proxy.is_some())]
        {
            if there {
                return Err(Refused::Unsupported(name));
            }
        }
        let given = network.allow_out.iter().flatten();
        let (addresses, words): (Vec<_>, Vec<_>) = given.partition(|text| said(text).is_some());
        let mut names = Vec::new();
        for word in words {
            let name = name(word).ok_or_else(|| Refused::NotAName(word.clone()))?;
            if !names.contains(&name) {
                names.push(name);
            }
        }
        let allowed = blocks(addresses.into_iter())?;
        let mut denied = blocks(network.deny_out.iter().flatten())?;
        if internet == Some(false) || denied.contains(&Block::EVERYWHERE) {
            denied = vec![Block::EVERYWHERE];
        }
        if denied.is_empty() {
            // Everything leaves as it is, and a name adds nothing to that.
            names.clear();
        }
        Ok(Self { names, allowed, denied })
    }
}

impl Egress {
    pub fn plan(network: &NetworkConfig, internet: Option<bool>) -> Result<Self, Refused> {
        let asked = Asked::read(network, internet)?;
        if asked.denied.is_empty() {
            return Ok(Self::Everything);
        }
        let to = |allow: bool| move |block: Block| Rule { allow, to: block.to_string(), only: None };
        let mut rules: Vec<Rule> = asked.allowed.into_iter().map(to(true)).collect();
        if !asked.names.is_empty() {
            let usual = [NAMES_FROM.to_owned()];
            for server in blocks(network.dns_servers.as_deref().unwrap_or(&usual).iter())? {
                for protocol in [Protocol::Udp, Protocol::Tcp] {
                    rules.push(Rule { only: Some((protocol, DNS)), ..to(true)(server) });
                }
            }
        }
        if rules.is_empty() && asked.denied == [Block::EVERYWHERE] {
            return Ok(Self::Nothing);
        }
        rules.extend(asked.denied.into_iter().map(to(false)));
        if rules.len() > MOST_RULES {
            return Err(Refused::TooMany(rules.len()));
        }
        Ok(Self::Rules(rules))
    }
}

/// The way out for what is allowed by name.
///
/// The turning is done in the sandbox, by rules its root can take away. Whoever does finds the addresses denied, by
/// virtax, outside the sandbox. So the turning is a convenience, and what decides is where the sandbox cannot reach.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exit {
    names: Vec<String>,
    /// What leaves by itself, although it is within what does not.
    direct: Vec<Block>,
    /// What virtax lets nobody send to, and is turned.
    turned: Vec<Block>,
}

impl Exit {
    /// None when nothing is allowed by name, or nothing is denied that a name could open.
    pub fn plan(network: &NetworkConfig, internet: Option<bool>) -> Result<Option<Self>, Refused> {
        let Asked { names, allowed, denied } = Asked::read(network, internet)?;
        Ok((!names.is_empty()).then_some(Self { names, direct: allowed, turned: denied }))
    }

    #[must_use]
    pub fn lets(&self, to: &str) -> bool {
        let to = to.strip_suffix('.').unwrap_or(to).to_ascii_lowercase();
        self.names.iter().any(|name| match name.strip_prefix('*') {
            Some(below) => to.len() > below.len() && to.ends_with(below),
            None => *name == to,
        })
    }

    /// What the program in the sandbox is told, a word and what it is for in each line. The names are not for it: they
    /// are there so that two that differ in them alone differ.
    #[must_use]
    pub fn text(&self) -> String {
        let names = self.names.iter().map(|name| format!("name {name}\n"));
        let direct = self.direct.iter().map(|block| format!("direct {block}\n"));
        let turned = self.turned.iter().map(|block| format!("turned {block}\n"));
        let ports = [HTTP, HTTPS].into_iter().map(|(port, at)| format!("port {port} {at}\n"));
        names.chain(direct).chain(turned).chain(ports).collect()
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
        let to = to.parse::<Ipv4Addr>().unwrap();
        match egress {
            Egress::Everything => true,
            Egress::Nothing => false,
            Egress::Rules(rules) => rules
                .iter()
                .find(|rule| rule.only.is_none() && rule.to.parse::<Block>().unwrap().holds(to))
                .is_none_or(|rule| rule.allow),
        }
    }

    fn rule(allow: bool, to: &str) -> Rule {
        Rule { allow, to: to.to_owned(), only: None }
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
        assert_eq!(plan, Egress::Rules(vec![rule(false, "10.0.0.0/8")]));
    }

    #[test]
    fn what_cannot_be_enforced_is_refused() {
        for text in ["", "*", "*.", "a b", "a..b", "a.*.b", "1.1.1", "1.1.1.1/33", "http://a.b", "a.b:443"] {
            let refused = Err(Refused::NotAName(text.to_owned()));
            assert_eq!(Egress::plan(&network(&[text], &["0.0.0.0/0"]), None), refused, "{text}");
        }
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
    fn a_name_opens_no_address_but_that_of_who_knows_names() {
        let asked = network(&["Example.com", "1.1.1.1"], &["0.0.0.0/0"]);
        let dns = |to: &str, protocol| Rule { only: Some((protocol, 53)), ..rule(true, to) };
        let rules = |to: &str| {
            let dns = [dns(to, Protocol::Udp), dns(to, Protocol::Tcp)];
            Egress::Rules([&[rule(true, "1.1.1.1/32")][..], &dns, &[rule(false, "0.0.0.0/0")]].concat())
        };
        assert_eq!(Egress::plan(&asked, None), Ok(rules("8.8.8.8/32")));
        let served = |by: &[&str]| Some(by.iter().map(|text| (*text).to_owned()).collect());
        let asked = NetworkConfig { dns_servers: served(&["9.9.9.9"]), ..asked };
        assert_eq!(Egress::plan(&asked, None), Ok(rules("9.9.9.9/32")));
        let asked = NetworkConfig { dns_servers: served(&[]), ..network(&["example.com"], &["0.0.0.0/0"]) };
        assert_eq!(Egress::plan(&asked, None), Ok(Egress::Nothing));
        assert_eq!(Egress::plan(&network(&["example.com"], &[]), None), Ok(Egress::Everything));
    }

    #[test]
    fn a_name_is_let_out_when_it_is_named_or_below_one_that_is() {
        let asked = network(&["Example.com.", "*.e2b.dev"], &["0.0.0.0/0"]);
        let exit = Exit::plan(&asked, None).unwrap().unwrap();
        for (name, out) in [
            ("example.com", true),
            ("EXAMPLE.com.", true),
            ("www.example.com", false),
            ("badexample.com", false),
            ("a.e2b.dev", true),
            ("a.b.e2b.dev", true),
            ("e2b.dev", false),
            ("note2b.dev", false),
            (".e2b.dev", false),
            ("", false),
        ] {
            assert_eq!(exit.lets(name), out, "{name}");
        }
    }

    #[test]
    fn the_sandbox_is_told_what_to_turn() {
        let asked = network(&["example.com", "1.1.1.1"], &["10.0.0.0/8", "9.9.9.9"]);
        let text = Exit::plan(&asked, None).unwrap().unwrap().text();
        let lines = "name example.com\ndirect 1.1.1.1/32\nturned 10.0.0.0/8\nturned 9.9.9.9/32\n";
        assert_eq!(text, format!("{lines}port 80 3080\nport 443 3443\n"));
        assert_eq!(Exit::plan(&network(&["example.com"], &[]), None), Ok(None));
        assert_eq!(Exit::plan(&network(&["1.1.1.1"], &["0.0.0.0/0"]), None), Ok(None));
        let without = Exit::plan(&network(&["example.com"], &[]), Some(false)).unwrap();
        assert!(without.unwrap().text().contains("turned 0.0.0.0/0\n"));
    }

    #[test]
    fn ipv6_is_never_let_out_and_never_in_the_way() {
        let plan = Egress::plan(&network(&["2606:4700::/32"], &["::/0", "8.8.8.8"]), None).unwrap();
        assert_eq!(plan, Egress::Rules(vec![rule(false, "8.8.8.8/32")]));
    }
}
