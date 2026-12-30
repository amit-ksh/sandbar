//! The account E2B's clients expect: `user`, which an ordinary image does not have.

pub const NAME: &str = "user";
pub const HOME: &str = "/home/user";

#[derive(Debug, PartialEq, Eq)]
pub struct Account {
    pub uid: u32,
    /// The files with the account in them.
    pub passwd: String,
    pub group: String,
    /// None when the image has none.
    pub shadow: Option<String>,
}

fn numbers(file: &str) -> impl Iterator<Item = u32> + '_ {
    file.lines().filter_map(|line| line.split(':').nth(2)?.parse().ok())
}

fn has(file: &str) -> bool {
    file.lines().any(|line| line.split(':').next() == Some(NAME))
}

fn with(file: &str, line: &str) -> String {
    let end = if file.is_empty() || file.ends_with('\n') { "" } else { "\n" };
    format!("{file}{end}{line}\n")
}

/// The account to make, or none when the image has one of the name, which is then left as it is.
///
/// It has no password, and none lets anybody in as it. An `x` in passwd says that there is more in shadow, and without
/// that the account is a broken one, which `sudo` refuses.
pub fn needed(passwd: &str, group: &str, shadow: Option<&str>, shell: &str) -> Option<Account> {
    if has(passwd) {
        return None;
    }
    // One number for both, free in both: files made by the account are then its own under either.
    let uid = (1000..60_000).find(|id| !numbers(passwd).chain(numbers(group)).any(|taken| taken == *id))?;
    let gid = group
        .lines()
        .find(|line| line.split(':').next() == Some(NAME))
        .and_then(|line| line.split(':').nth(2)?.parse().ok());
    let password = if shadow.is_some() { "x" } else { "*" };
    Some(Account {
        uid,
        passwd: with(passwd, &format!("{NAME}:{password}:{uid}:{}::{HOME}:{shell}", gid.unwrap_or(uid))),
        shadow: shadow.map(|shadow| {
            if has(shadow) { shadow.to_owned() } else { with(shadow, &format!("{NAME}:*::0:99999:7:::")) }
        }),
        group: if gid.is_some() { group.to_owned() } else { with(group, &format!("{NAME}:x:{uid}:")) },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ordinary_image_gets_the_account() {
        let made =
            needed("root:x:0:0:root:/root:/bin/bash\n", "root:x:0:\n", Some("root:*:1::::::\n"), "/bin/bash").unwrap();
        assert_eq!(made.uid, 1000);
        assert!(made.passwd.ends_with("\nuser:x:1000:1000::/home/user:/bin/bash\n"));
        assert!(made.group.ends_with("\nuser:x:1000:\n"));
        assert_eq!(made.shadow.unwrap(), "root:*:1::::::\nuser:*::0:99999:7:::\n");
    }

    #[test]
    fn an_image_without_shadow_is_not_promised_one() {
        let made = needed("", "", None, "/bin/sh").unwrap();
        assert_eq!((made.passwd.as_str(), made.shadow), ("user:*:1000:1000::/home/user:/bin/sh\n", None));
    }

    #[test]
    fn an_image_with_the_account_is_left_alone() {
        assert_eq!(needed("user:x:1234:1234::/home/user:/bin/sh\n", "", None, "/bin/sh"), None);
        assert!(needed("username:x:1000:1000::/:/bin/sh\n", "", None, "/bin/sh").is_some());
    }

    #[test]
    fn a_number_taken_in_either_file_is_passed_over() {
        let made =
            needed("node:x:1000:1000::/home/node:/bin/sh", "node:x:1000:\ndocker:x:1001:", None, "/bin/sh").unwrap();
        assert_eq!(made.uid, 1002);
        assert!(made.passwd.starts_with("node:x:1000:1000::/home/node:/bin/sh\nuser:*:1002:"));
    }

    #[test]
    fn a_group_of_the_name_is_joined() {
        let made = needed("", "user:x:50:\n", None, "/bin/sh").unwrap();
        assert_eq!(made.group, "user:x:50:\n");
        assert!(made.passwd.contains(":1000:50:"));
    }

    #[test]
    fn a_broken_line_does_no_harm() {
        assert_eq!(needed("\n::\nx\n", "+\n", None, "/bin/sh").unwrap().uid, 1000);
    }
}
