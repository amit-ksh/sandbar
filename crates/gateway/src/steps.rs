//! The steps of a template, run in a machine through envd. They mean what they mean to E2B's builder, and need of the
//! image a shell, `tar` for COPY, and `useradd` or `adduser` for a USER it does not have.

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use sandbar_core::Context;
use tokio::time::{sleep, timeout};

use crate::clock;
use crate::cluster::{Cluster, Fault};
use crate::envd;
use crate::files::Files;
use crate::process::{self, Command, Event};

const SYSTEM_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// What a start command without a ready command is given, as by E2B.
const READY: &str = "sleep 20";
const READY_AGAIN: Duration = Duration::from_millis(200);
const READY_WITHIN: Duration = Duration::from_secs(600);
const MOST_ENTRIES: usize = 20_000;
const LONGEST_LINE: usize = 4_096;

/// Where a path that is not absolute starts: in the working directory, or in the user's home when none was set.
const PLACE: &str = r#"
at=$SANDBAR_AT
[ -n "$at" ] || at=$(eval echo "~$SANDBAR_USER")
to=$SANDBAR_TO
case $to in /*) ;; *) to=$at/$to ;; esac
"#;

/// Directories that were there keep their owner.
const WORKDIR: &str = r#"
if [ ! -d "$to" ]; then
  first=$to
  while up=$(dirname "$first"); [ ! -d "$up" ]; do first=$up; done
  mkdir -p "$to" && chown -R "$SANDBAR_USER:" "$first" || exit 1
fi
cd "$to" && pwd
"#;

/// As Docker copies: a directory is merged into the one that is there, a file or a link goes to the path, or into it
/// when it ends in a slash.
const COPY: &str = r#"
set -e
tar=/tmp/$SANDBAR_FILES.tar got=/tmp/$SANDBAR_FILES.files
trap 'rm -rf "$tar" "$got"' EXIT
mkdir -p "$got"
tar -xf "$tar" -C "$got"
from=$got/$SANDBAR_FROM
if [ -d "$from" ] && [ ! -L "$from" ]; then
  chown -R "$SANDBAR_OWNER" "$from"
  [ -z "$SANDBAR_MODE" ] || chmod -R "$SANDBAR_MODE" "$from"
  mkdir -p "$to"
  keep=
  if tar --version 2>/dev/null | grep -q GNU; then keep='--keep-directory-symlink --no-overwrite-dir'; fi
  tar -cf "$tar" -C "$from" .
  tar -xpf "$tar" -C "$to" $keep
elif [ -e "$from" ] || [ -L "$from" ]; then
  case $to in */) mkdir -p "$to" ;; *) mkdir -p "$(dirname "$to")" ;; esac
  chown -h "$SANDBAR_OWNER" "$from"
  [ -L "$from" ] || [ -z "$SANDBAR_MODE" ] || chmod "$SANDBAR_MODE" "$from"
  mv -f "$from" "$to"
else
  echo "there is no $SANDBAR_FROM among the files" >&2
  exit 1
fi
"#;

const USER: &str = r#"
name=$SANDBAR_NAME
if ! id -u "$name" >/dev/null 2>&1; then
  if command -v useradd >/dev/null; then
    useradd --create-home --shell "$(command -v bash || echo /bin/sh)" "$name" || exit 1
  else
    adduser -D "$name" || exit 1
  fi
fi
if [ "$SANDBAR_SUDO" = true ]; then
  passwd -d "$name" >/dev/null 2>&1
  mkdir -p /etc/sudoers.d
  echo "$name ALL=(ALL:ALL) NOPASSWD: ALL" >"/etc/sudoers.d/90-sandbar-$name" || exit 1
  chmod 440 "/etc/sudoers.d/90-sandbar-$name"
fi
"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub at: u64,
    pub level: Level,
    /// `base`, a step's number from 1, or `finalize`.
    pub step: String,
    pub message: String,
}

#[derive(Default)]
pub struct Log(Mutex<Vec<Entry>>);

impl Log {
    pub fn say(&self, step: &str, level: Level, message: &str) {
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let message = match entries.len() {
            ..MOST_ENTRIES => message.chars().take(LONGEST_LINE).collect(),
            MOST_ENTRIES => "the log is full: what follows is left out".to_owned(),
            _ => return,
        };
        entries.push(Entry { at: clock::now(), level, step: step.to_owned(), message });
    }

    pub fn entries<T>(&self, read: impl FnOnce(&[Entry]) -> T) -> T {
        read(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

#[derive(Clone, Debug)]
pub struct Step {
    /// In capitals.
    pub kind: String,
    pub args: Vec<String>,
    /// The archive a COPY takes its files from.
    pub files: Option<String>,
    /// Run it and all after it, whatever was kept of them.
    pub force: bool,
}

impl std::fmt::Display for Step {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.kind, self.args.join(" "))
    }
}

/// A machine a template is built in, and the step it is at.
pub struct Bench<'a> {
    pub cluster: &'a dyn Cluster,
    pub vm: &'a str,
    pub log: &'a Log,
    pub step: String,
}

/// Lines out of pieces that end anywhere.
#[derive(Default)]
struct Lines(String);

impl Lines {
    fn take(&mut self, text: &str) -> Vec<String> {
        self.0.push_str(text);
        let Some(end) = self.0.rfind('\n') else { return Vec::new() };
        let rest = self.0.split_off(end + 1);
        let whole = std::mem::replace(&mut self.0, rest);
        whole.lines().map(str::trim_end).filter(|line| !line.is_empty()).map(str::to_owned).collect()
    }
}

/// The part of a source path before its first pattern. The SDK has found what matches, and sent that alone.
fn fixed(path: &str) -> String {
    let parts: Vec<&str> = path
        .split('/')
        .take_while(|part| !part.contains(['*', '?', '[', '{']))
        .filter(|part| !part.is_empty())
        .collect();
    if parts.is_empty() { ".".to_owned() } else { parts.join("/") }
}

impl Bench<'_> {
    fn say(&self, level: Level, message: &str) {
        self.log.say(&self.step, level, message);
    }

    /// Runs a command to its end, and answers what it wrote to its standard output, or the last of it.
    async fn run(&self, command: Command<'_>, level: Level) -> Result<String, Fault> {
        const KEPT: usize = 65_536;
        let mut running = process::start(self.cluster, self.vm, &command).await?;
        let (mut kept, mut out, mut err) = (String::new(), Lines::default(), Lines::default());
        loop {
            match running.next().await? {
                Event::Output { text, error } => {
                    let lines = if error { &mut err } else { &mut out };
                    lines.take(&text).iter().for_each(|line| self.say(level, line));
                    if !error {
                        kept.push_str(&text);
                        if kept.len() > 2 * KEPT {
                            let from = kept.ceil_char_boundary(kept.len() - KEPT);
                            kept.drain(..from);
                        }
                    }
                }
                Event::Ended { code, status } => {
                    [out, err].iter_mut().flat_map(|lines| lines.take("\n")).for_each(|line| self.say(level, &line));
                    return if code == 0 { Ok(kept) } else { Err(Fault::Invalid(status)) };
                }
            }
        }
    }

    /// Runs one of the scripts above as root. What it is told, it is told in variables: nothing of a template's becomes
    /// part of a script's text.
    async fn script(&self, text: &str, context: &Context, told: &[(&str, &str)]) -> Result<String, Fault> {
        let mut env = context.env.clone();
        env.extend(told.iter().map(|(key, value)| (format!("SANDBAR_{key}"), (*value).to_owned())));
        let command = Command { text, user: "root", workdir: Some("/"), env: &with_path(env), token: None };
        self.run(command, Level::Debug).await
    }

    /// Puts in what the variables of the image and of the template are, where a text names them.
    async fn filled(&self, text: &str, context: &Context) -> Result<String, Fault> {
        if !text.contains('$') {
            return Ok(text.to_owned());
        }
        let quoted = text.replace('\\', "\\\\").replace('"', "\\\"").replace('`', "\\`").replace("$(", "\\$(");
        let env = with_path(context.env.clone());
        let text = format!("printf '%s' \"{quoted}\"");
        let command = Command { text: &text, user: "root", workdir: Some("/"), env: &env, token: None };
        self.run(command, Level::Debug).await
    }

    pub async fn run_step(&self, step: &Step, context: &mut Context, files: &Files) -> Result<(), Fault> {
        let arg = |at: usize| step.args.get(at).map_or("", String::as_str);
        let needs = |count: usize| match step.args.len() {
            there if there < count => Err(Fault::Invalid(format!("{} needs {count} arguments", step.kind))),
            _ => Ok(()),
        };
        let at = context.workdir.clone().unwrap_or_default();
        match step.kind.as_str() {
            "RUN" => {
                needs(1)?;
                let user = if arg(1).is_empty() { &context.user } else { arg(1) };
                let env = with_path(context.env.clone());
                let command =
                    Command { text: arg(0), user, workdir: context.workdir.as_deref(), env: &env, token: None };
                self.run(command, Level::Info).await.map_err(|fault| match fault {
                    Fault::Invalid(why) => Fault::Invalid(format!("failed to run command: command failed: {why}")),
                    fault => fault,
                })?;
            }
            "ENV" | "ARG" => {
                needs(2)?;
                let (pairs, rest) = step.args.as_chunks::<2>();
                if !rest.is_empty() {
                    return Err(Fault::Invalid(format!("{} needs a value for each name", step.kind)));
                }
                for [key, value] in pairs {
                    let value = self.filled(value, context).await?;
                    context.env.insert(key.clone(), value);
                }
            }
            "WORKDIR" => {
                needs(1)?;
                let to = self.filled(arg(0), context).await?;
                let told = [("AT", at.as_str()), ("USER", &context.user), ("TO", &to)];
                let place = self.script(&format!("{PLACE}{WORKDIR}"), context, &told).await?;
                // A login shell may have said something before.
                context.workdir = place.lines().last().map(str::to_owned);
            }
            "USER" => {
                needs(1)?;
                let name = self.filled(arg(0), context).await?;
                let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"_-.".contains(&byte);
                if name.is_empty() || name.starts_with('-') || !name.bytes().all(plain) {
                    return Err(Fault::Invalid(format!("'{name}' is no name of a user")));
                }
                self.script(USER, context, &[("NAME", &name), ("SUDO", arg(1))]).await?;
                context.user = name;
            }
            "COPY" | "ADD" => {
                needs(2)?;
                let hash = step.files.as_deref().filter(|hash| !hash.is_empty());
                let hash = hash.ok_or_else(|| Fault::Invalid(format!("{} needs its files' hash", step.kind)))?;
                let to = self.filled(arg(1), context).await?;
                let owner = if arg(2).is_empty() { context.user.as_str() } else { arg(2) };
                let owner = if owner.contains(':') { owner.to_owned() } else { format!("{owner}:{owner}") };
                let (size, content) = files.read(hash).await?;
                envd::write(self.cluster, self.vm, None, &format!("/tmp/{hash}.tar"), size, content).await?;
                let from = fixed(arg(0));
                let told = [
                    ("AT", at.as_str()),
                    ("USER", &context.user),
                    ("TO", &to),
                    ("FILES", hash),
                    ("FROM", &from),
                    ("OWNER", &owner),
                    ("MODE", arg(3)),
                ];
                self.script(&format!("{PLACE}{COPY}"), context, &told).await?;
            }
            kind => return Err(Fault::Invalid(format!("this server knows no step {kind}"))),
        }
        Ok(())
    }

    /// Runs the start command, and waits until the ready command succeeds. The start command runs on.
    pub async fn settle(&self, context: &Context) -> Result<(), Fault> {
        let env = with_path(context.env.clone());
        let command =
            |text| Command { text, user: &context.user, workdir: context.workdir.as_deref(), env: &env, token: None };
        let ready = match (&context.ready, &context.start) {
            (Some(ready), _) => ready,
            (None, Some(_)) => READY,
            (None, None) => return Ok(()),
        };
        let started = match &context.start {
            Some(start) => {
                self.say(Level::Info, &format!("Running the start command: {start}"));
                Some(process::start(self.cluster, self.vm, &command(start)).await?)
            }
            None => None,
        };
        let ends_badly = async {
            let mut lines = Lines::default();
            let Some(mut running) = started else { return std::future::pending().await };
            loop {
                match running.next().await {
                    Ok(Event::Output { text, .. }) => {
                        lines.take(&text).iter().for_each(|line| self.say(Level::Info, line));
                    }
                    // One that has done its work and ended is as good as one that runs on.
                    Ok(Event::Ended { code: 0, .. }) => return std::future::pending().await,
                    Ok(Event::Ended { status, .. }) => {
                        return Fault::Invalid(format!("the start command failed: {status}"));
                    }
                    Err(fault) => return fault,
                }
            }
        };
        let is_ready = async {
            self.say(Level::Info, &format!("Waiting until this succeeds: {ready}"));
            while let Err(fault) = self.run(command(ready), Level::Debug).await {
                self.say(Level::Debug, &format!("not ready: {fault}"));
                sleep(READY_AGAIN).await;
            }
        };
        tokio::select! {
            fault = ends_badly => Err(fault),
            ready = timeout(READY_WITHIN, is_ready) => {
                ready.map_err(|_| Fault::Invalid(format!("not ready within {} s", READY_WITHIN.as_secs())))
            }
        }
    }
}

/// With a PATH of its own a template would lose the system's.
fn with_path(mut env: std::collections::BTreeMap<String, String>) -> std::collections::BTreeMap<String, String> {
    if let Some(path) = env.get_mut("PATH") {
        *path = format!("{path}:{SYSTEM_PATH}");
    }
    env
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_is_known_up_to_its_first_pattern() {
        for (path, before) in [
            ("folder/*", "folder"),
            ("folder/a.txt", "folder/a.txt"),
            ("./a/b/", "./a/b"),
            ("*.txt", "."),
            (".", "."),
            ("a/{b,c}/d", "a"),
        ] {
            assert_eq!(fixed(path), before, "{path}");
        }
    }

    #[test]
    fn lines_are_put_together_from_pieces() {
        let mut lines = Lines::default();
        assert_eq!(lines.take("on"), [""; 0]);
        assert_eq!(lines.take("e\n\ntwo\r\nthr"), ["one", "two"]);
        assert_eq!(lines.take("\n"), ["thr"]);
    }

    #[test]
    fn a_log_says_when_it_is_full() {
        let log = Log::default();
        (0..MOST_ENTRIES + 10).for_each(|_| log.say("1", Level::Info, "a"));
        log.entries(|entries| {
            assert_eq!(entries.len(), MOST_ENTRIES + 1);
            assert!(entries.last().is_some_and(|last| last.message.contains("full")));
        });
    }
}
