//! Which ports connections leave from.
//!
//! Linux picks the port a connection leaves from by a secret it draws once, as it boots. Machines started from one point
//! share that secret: one that gets the address of another that has just gone leaves from the very port that one did.
//! Their clocks, which TCP puts into each packet, go on from the point's as well. So a far end that still holds the old
//! connection is asked for a new one by packets older than those it has seen, and turns them away until the clock is
//! past that. The secret cannot be drawn again, but ports are counted from the lowest there is, and that can be another
//! in each machine.

pub const RANGE: &str = "/proc/sys/net/ipv4/ip_local_port_range";

/// What Linux has when nobody has said otherwise.
const LOWEST: u16 = 32_768;
const HIGHEST: u16 = 60_999;
/// How far the lowest moves at most. It leaves every machine 20,000 ports, and never one below Linux's own lowest, where
/// a sandbox's servers listen.
const FURTHEST: u16 = 8_192;

/// The range to have in the place of `now`, or none when somebody has chosen that one.
pub fn moved(now: &str, random: u16) -> Option<String> {
    let mut ends = now.split_whitespace().map(str::parse::<u16>);
    let (Some(Ok(low)), Some(Ok(HIGHEST)), None) = (ends.next(), ends.next(), ends.next()) else { return None };
    // A machine whose source was moved is moved again.
    if !(LOWEST..LOWEST + FURTHEST).contains(&low) {
        return None;
    }
    // Even, as Linux wants the two ends to differ in that.
    Some(format!("{} {HIGHEST}", LOWEST + random % FURTHEST / 2 * 2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lowest_moves_and_stays_even() {
        assert_eq!(moved("32768\t60999\n", 0).as_deref(), Some("32768 60999"));
        assert_eq!(moved("32768\t60999\n", 4_001).as_deref(), Some("36768 60999"));
        assert_eq!(moved("32768\t60999\n", u16::MAX).as_deref(), Some("40958 60999"));
    }

    #[test]
    fn what_was_moved_is_moved_again() {
        for random in [0, 1, 8_191, 8_192, 40_000, u16::MAX] {
            let once = moved("32768\t60999\n", random).unwrap();
            assert_eq!(moved(&once, 10).as_deref(), Some("32778 60999"), "after {once}");
        }
    }

    #[test]
    fn a_range_somebody_chose_stays() {
        for chosen in ["1024\t65535\n", "32768\t65535\n", "40960\t60999\n", "20000 60999", "60999", "", "a b"] {
            assert_eq!(moved(chosen, 7), None, "{chosen:?}");
        }
    }
}
