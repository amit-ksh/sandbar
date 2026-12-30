//! Templates: what one leaves to the sandboxes made from it, and the names of the steps it was built by.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::record::{Labels, TooLarge, Unreadable, get_json, put_json};

const CONTEXT: &str = "sandbar.context.";
const TAG: &str = "sandbar.tag.";
/// What a name without a tag means.
pub const DEFAULT_TAG: &str = "default";
/// A label's key has at most 63 bytes.
const LONGEST_TAG: usize = 63 - TAG.len();

/// Where a build has got to, besides the machine itself. A template's sandboxes start in it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Context {
    pub user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// The command that runs in it, and the one that says when that is ready.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready: Option<String>,
}

impl Default for Context {
    fn default() -> Self {
        Self { user: "user".to_owned(), workdir: None, env: BTreeMap::new(), start: None, ready: None }
    }
}

impl Context {
    pub fn put(&self, labels: &mut Labels) -> Result<(), TooLarge> {
        put_json(labels, CONTEXT, self)
    }

    pub fn get(labels: &Labels) -> Result<Self, Unreadable> {
        get_json(labels, CONTEXT)
    }
}

/// `NAME` or `NAME:TAG`.
#[must_use]
pub fn name_and_tag(text: &str) -> (&str, Option<&str>) {
    text.split_once(':').map_or((text, None), |(name, tag)| (name, Some(tag)))
}

#[must_use]
pub fn is_tag(text: &str) -> bool {
    (1..=LONGEST_TAG).contains(&text.len())
        && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

#[must_use]
pub fn is_name(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_".contains(&byte))
}

pub fn tags(labels: &Labels) -> impl Iterator<Item = &str> {
    labels.range(TAG.to_owned()..).map_while(|(key, _)| key.strip_prefix(TAG))
}

pub fn tag(labels: &mut Labels, tag: &str) {
    labels.insert(format!("{TAG}{tag}"), "1".to_owned());
}

/// Takes a tag off, and says whether it was there.
pub fn untag(labels: &mut Labels, tag: &str) -> bool {
    labels.remove(&format!("{TAG}{tag}")).is_some()
}

#[must_use]
pub fn has_tag(labels: &Labels, tag: &str) -> bool {
    labels.contains_key(&format!("{TAG}{tag}"))
}

/// The name of what a step makes: that of the step before it, and all that the step is. The same steps on the same base
/// have the same name, and a step that changes gives every later one another.
#[must_use]
pub fn layer(before: &str, parts: &[&str]) -> String {
    let mut hash = Sha256::new();
    for part in std::iter::once(&before).chain(parts) {
        // With its length, so that no two lists of parts read the same.
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    hash.finalize().iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_context_is_read_back_as_it_was() {
        let mut labels = Labels::new();
        assert_eq!(Context::get(&labels).unwrap(), Context::default());
        let context = Context {
            user: "root".to_owned(),
            workdir: Some("/app".to_owned()),
            env: BTreeMap::from([("PATH".to_owned(), "/a:".repeat(300))]),
            start: Some("./run \"$X\"".to_owned()),
            ready: None,
        };
        context.put(&mut labels).unwrap();
        assert_eq!(Context::get(&labels).unwrap(), context);
        let large = Context { start: Some("x".repeat(20_000)), ..context };
        assert!(large.put(&mut labels).is_err());
    }

    #[test]
    fn tags_are_put_on_and_taken_off() {
        let mut labels = Labels::from([("sandbar.template".to_owned(), "t".to_owned())]);
        for name in ["v1", "default"] {
            assert!(is_tag(name));
            tag(&mut labels, name);
        }
        assert_eq!(tags(&labels).collect::<Vec<_>>(), ["default", "v1"]);
        assert!(untag(&mut labels, "v1"));
        assert!(!untag(&mut labels, "v1"));
        assert!(has_tag(&labels, "default"));
        assert!(!is_tag("") && !is_tag("a:b") && !is_tag(&"a".repeat(64)));
        assert_eq!(name_and_tag("a:v1"), ("a", Some("v1")));
        assert_eq!(name_and_tag("a"), ("a", None));
    }

    #[test]
    fn a_layer_is_named_by_all_that_came_before_it() {
        let one = layer("base", &["RUN", "a", "b"]);
        assert_eq!(one, layer("base", &["RUN", "a", "b"]));
        for other in [layer("base2", &["RUN", "a", "b"]), layer("base", &["RUN", "ab"]), layer("base", &["RUN", "a b"])]
        {
            assert_ne!(one, other);
        }
    }
}
