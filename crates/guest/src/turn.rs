//! Turns what a sandbox may reach by name alone to the host service that reads the name.
//!
//! virtax denies the addresses themselves, outside the machine. In here the kernel's nat gives such a connection another
//! destination before it leaves. The rules are written to nf_tables over netlink, as an image need not have a program
//! for it. They are one table, replaced whole and in one transaction, so there is no moment with half of them.

use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    first: Ipv4Addr,
    length: u8,
}

/// The host service's answer, read.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Turns {
    /// Leaves as it is, though it is within what is turned.
    direct: Vec<Block>,
    turned: Vec<Block>,
    /// A port, and the one its connections are given instead.
    ports: Vec<(u16, u16)>,
}

impl Turns {
    /// None when a line cannot be read. One with a word that is not known here is passed over.
    pub fn read(text: &str) -> Option<Self> {
        let mut turns = Self::default();
        for line in text.lines() {
            let mut words = line.split(' ');
            match (words.next()?, words.next()?, words.next()) {
                ("direct", block, None) => turns.direct.push(Block::read(block)?),
                ("turned", block, None) => turns.turned.push(Block::read(block)?),
                ("port", port, Some(at)) => turns.ports.push((port.parse().ok()?, at.parse().ok()?)),
                _ => {}
            }
        }
        Some(turns)
    }
}

impl Block {
    fn read(text: &str) -> Option<Self> {
        let (first, length) = text.split_once('/')?;
        let length = length.parse().ok().filter(|length| *length <= 32)?;
        Some(Self { first: first.parse().ok()?, length })
    }

    fn mask(self) -> [u8; 4] {
        u32::MAX.checked_shl(32 - u32::from(self.length)).unwrap_or(0).to_be_bytes()
    }
}

/// The device that leads out, by the kernel's `/proc/net/route`.
pub fn way_out(routes: &str) -> Option<&str> {
    routes.lines().skip(1).find_map(|line| {
        let mut words = line.split_ascii_whitespace();
        let (device, to) = (words.next()?, words.next()?);
        (to == "00000000" && words.nth(5)? == "00000000").then_some(device)
    })
}

/// What is said to the kernel, from linux/netfilter/nfnetlink.h and nf_tables.h.
pub mod say {
    use super::{Block, Ipv4Addr, Turns};

    const REQUEST: u16 = 1;
    const ACK: u16 = 4;
    const CREATE: u16 = 0x400;
    const APPEND: u16 = 0x800;
    const NESTED: u16 = 0x8000;

    const BATCH_BEGIN: u16 = 16;
    const BATCH_END: u16 = 17;
    const NFTABLES: u16 = 10;
    const NEW_TABLE: u16 = NFTABLES << 8;
    const GET_TABLE: u16 = NFTABLES << 8 | 1;
    const DELETE_TABLE: u16 = NFTABLES << 8 | 2;
    const NEW_CHAIN: u16 = NFTABLES << 8 | 3;
    const NEW_RULE: u16 = NFTABLES << 8 | 6;

    const UNSPECIFIED: u8 = 0;
    const IPV4: u8 = 2;
    const TABLE: &[u8] = b"sandbar\0";
    const CHAIN: &[u8] = b"exit\0";

    const ACCEPT: u32 = 1;
    const TCP: u8 = 6;
    /// Register 0 is the verdict, and these hold what a rule looks at.
    const VERDICT: u32 = 0;
    const FIRST: u32 = 1;
    const SECOND: u32 = 2;

    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let length = u16::try_from(4 + value.len()).unwrap_or(u16::MAX);
        let mut out = [length.to_ne_bytes(), kind.to_ne_bytes()].concat();
        out.extend(value);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    fn number(kind: u16, value: u32) -> Vec<u8> {
        attribute(kind, &value.to_be_bytes())
    }

    fn nest(kind: u16, parts: &[Vec<u8>]) -> Vec<u8> {
        attribute(kind | NESTED, &parts.concat())
    }

    /// A message with its headers. Its number is its place, by which the kernel's answers name it.
    fn message(kind: u16, flags: u16, family: u8, resource: u16, number: u32, attributes: &[Vec<u8>]) -> Vec<u8> {
        let attributes = attributes.concat();
        let length = u32::try_from(20 + attributes.len()).unwrap_or(u32::MAX);
        let mut out = length.to_ne_bytes().to_vec();
        out.extend(kind.to_ne_bytes());
        out.extend((flags | REQUEST).to_ne_bytes());
        out.extend(number.to_ne_bytes());
        out.extend([0; 4]);
        out.extend([family, 0]);
        out.extend(resource.to_be_bytes());
        out.extend(attributes);
        out
    }

    fn expression(name: &str, parts: &[Vec<u8>]) -> Vec<u8> {
        nest(1, &[attribute(1, &[name.as_bytes(), b"\0"].concat()), nest(2, parts)])
    }

    fn meta(key: u32) -> Vec<u8> {
        expression("meta", &[number(1, FIRST), number(2, key)])
    }

    fn payload(base: u32, offset: u32, length: u32) -> Vec<u8> {
        expression("payload", &[number(1, FIRST), number(2, base), number(3, offset), number(4, length)])
    }

    fn compare(unlike: bool, with: &[u8]) -> Vec<u8> {
        expression("cmp", &[number(1, FIRST), number(2, u32::from(unlike)), nest(3, &[attribute(1, with)])])
    }

    fn load(into: u32, value: &[u8]) -> Vec<u8> {
        expression("immediate", &[number(1, into), nest(2, &[attribute(1, value)])])
    }

    fn accept() -> Vec<u8> {
        expression("immediate", &[number(1, VERDICT), nest(2, &[nest(2, &[number(1, ACCEPT)])])])
    }

    /// The packet's destination is in the block.
    fn towards(block: Block) -> Vec<Vec<u8>> {
        const NETWORK_HEADER: u32 = 1;
        const DESTINATION: u32 = 16;
        let masked = expression(
            "bitwise",
            &[
                number(1, FIRST),
                number(2, FIRST),
                number(3, 4),
                nest(4, &[attribute(1, &block.mask())]),
                nest(5, &[attribute(1, &[0; 4])]),
            ],
        );
        vec![payload(NETWORK_HEADER, DESTINATION, 4), masked, compare(false, &block.first.octets())]
    }

    fn protocol_is_tcp() -> Vec<Vec<u8>> {
        const L4_PROTOCOL: u32 = 16;
        vec![meta(L4_PROTOCOL), compare(false, &[TCP])]
    }

    fn port_is(port: u16) -> Vec<Vec<u8>> {
        const TRANSPORT_HEADER: u32 = 2;
        vec![payload(TRANSPORT_HEADER, 2, 2), compare(false, &port.to_be_bytes())]
    }

    fn sent_to(address: Ipv4Addr, port: u16) -> Vec<Vec<u8>> {
        const DESTINATION_NAT: u32 = 1;
        let parts = [number(1, DESTINATION_NAT), number(2, u32::from(IPV4)), number(3, FIRST), number(5, SECOND)];
        vec![load(FIRST, &address.octets()), load(SECOND, &port.to_be_bytes()), expression("nat", &parts)]
    }

    /// Whether the table is there: the kernel answers with it, or that there is none.
    pub fn is_there() -> Vec<u8> {
        message(GET_TABLE, ACK, IPV4, 0, 1, &[attribute(1, TABLE)])
    }

    /// One transaction, and how many answers it gets. With no turns the table goes and none comes.
    pub fn replace(turns: Option<(&Turns, &str)>, service: Ipv4Addr) -> (Vec<u8>, u32) {
        let mut said = message(BATCH_BEGIN, 0, UNSPECIFIED, NFTABLES, 0, &[]);
        let mut count = 0;
        let mut say = |kind, flags, attributes: &[Vec<u8>]| {
            count += 1;
            said.extend(message(kind, flags | ACK, IPV4, 0, count, attributes));
        };
        // One cannot take away what is not there, so it is made first.
        say(NEW_TABLE, CREATE, &[attribute(1, TABLE)]);
        say(DELETE_TABLE, 0, &[attribute(1, TABLE)]);
        if let Some((turns, device)) = turns {
            const LOCAL_OUT: u32 = 3;
            // Where nat of destinations belongs: `dstnat` in nft.
            const PRIORITY: i32 = -100;
            say(NEW_TABLE, CREATE, &[attribute(1, TABLE)]);
            let hook = nest(4, &[number(1, LOCAL_OUT), attribute(2, &PRIORITY.to_be_bytes())]);
            let chain = [attribute(1, TABLE), attribute(3, CHAIN), hook, number(5, ACCEPT), attribute(7, b"nat\0")];
            say(NEW_CHAIN, CREATE, &chain);
            let mut rule = |expressions: &[Vec<Vec<u8>>]| {
                let rule = [attribute(1, TABLE), attribute(2, CHAIN), nest(4, &expressions.concat())];
                say(NEW_RULE, CREATE | APPEND, &rule);
            };
            const OUT_BY_NAME: u32 = 7;
            let mut name = [0; 16];
            name.iter_mut().zip(device.bytes()).for_each(|(at, byte)| *at = byte);
            // What stays in the machine, or goes to its containers, is its own affair.
            rule(&[vec![meta(OUT_BY_NAME), compare(true, &name), accept()]]);
            // The host services themselves, and with them where envd asks who it is.
            let services = Block { first: Ipv4Addr::new(169, 254, 0, 0), length: 16 };
            for block in [services].iter().chain(&turns.direct) {
                rule(&[towards(*block), vec![accept()]]);
            }
            for block in &turns.turned {
                for (port, at) in &turns.ports {
                    rule(&[protocol_is_tcp(), towards(*block), port_is(*port), sent_to(service, *at)]);
                }
            }
        }
        said.extend(message(BATCH_END, 0, UNSPECIFIED, NFTABLES, count + 1, &[]));
        (said, count)
    }

    /// What the kernel answered: for each message the number of what it is for, and the error, 0 for none.
    pub fn answers(read: &[u8]) -> Vec<(u32, i32)> {
        const ERROR: u16 = 2;
        let mut answers = Vec::new();
        let mut rest = read;
        while let Some((header, _)) = rest.split_first_chunk::<16>() {
            let [a, b, c, d, e, f, _, _, g, h, i, j, ..] = *header;
            let length = u32::from_ne_bytes([a, b, c, d]) as usize;
            if u16::from_ne_bytes([e, f]) == ERROR
                && let Some(Ok(error)) = rest.get(16..20).map(TryInto::try_into)
            {
                answers.push((u32::from_ne_bytes([g, h, i, j]), i32::from_ne_bytes(error)));
            }
            rest = rest.get(length.max(16).next_multiple_of(4)..).unwrap_or_default();
        }
        answers
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_transaction_is_messages_end_to_end() {
            let turns = Turns::read("direct 1.1.1.1/32\nturned 0.0.0.0/0\nport 80 3080\nport 443 3443\n").unwrap();
            for (turns, count) in [(None, 2), (Some((&turns, "eth0")), 9)] {
                let (said, answers) = replace(turns, Ipv4Addr::new(169, 254, 169, 254));
                assert_eq!(answers, count);
                let (mut rest, mut kinds) = (&said[..], Vec::new());
                while !rest.is_empty() {
                    let length = u32::from_ne_bytes(rest[..4].try_into().unwrap()) as usize;
                    assert_eq!(length % 4, 0);
                    kinds.push(u16::from_ne_bytes(rest[4..6].try_into().unwrap()));
                    rest = &rest[length..];
                }
                assert_eq!((kinds.first(), kinds.last()), (Some(&BATCH_BEGIN), Some(&BATCH_END)));
                assert_eq!(kinds.len() as u32, count + 2);
            }
        }

        #[test]
        fn the_kernels_answers_are_read() {
            let answer = |number: u32, error: i32| {
                let mut out = [36_u32.to_ne_bytes(), [2, 0, 0, 0], number.to_ne_bytes(), [0; 4]].concat();
                out.extend(error.to_ne_bytes());
                out.resize(36, 0);
                out
            };
            assert_eq!(answers(&[answer(1, 0), answer(2, -2)].concat()), [(1, 0), (2, -2)]);
            assert_eq!(answers(&[]), []);
            assert_eq!(answers(&[0; 40]), []);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_is_read_by_the_line() {
        let read = Turns::read("name a.b\ndirect 1.1.1.1/32\nturned 10.0.0.0/8\nport 80 3080\n").unwrap();
        let block = |first: [u8; 4], length| Block { first: first.into(), length };
        assert_eq!((read.direct, read.turned), (vec![block([1, 1, 1, 1], 32)], vec![block([10, 0, 0, 0], 8)]));
        assert_eq!(read.ports, [(80, 3080)]);
        assert_eq!(Turns::read(""), Some(Turns::default()));
        for text in ["direct", "direct 1.1.1.1", "turned 1.1.1.1/33", "port 80 x", "\n"] {
            assert_eq!(Turns::read(text), None, "{text:?}");
        }
        assert_eq!(block([0; 4], 0).mask(), [0; 4]);
        assert_eq!(block([10, 0, 0, 0], 12).mask(), [255, 240, 0, 0]);
    }

    #[test]
    fn the_way_out_is_where_the_default_route_goes() {
        let routes = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                      docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
                      eth0\t00000000\t0100400A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n";
        assert_eq!(way_out(routes), Some("eth0"));
        assert_eq!(way_out("Iface\n"), None);
    }
}
