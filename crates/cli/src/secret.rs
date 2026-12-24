//! Where secrets come from and go to. A key is never an argument: the
//! command line and the configuration name a source or a sink, and the bytes
//! pass through it.
//!
//! - `-`: standard input (a source) or output (a sink, refused on a terminal)
//! - `file:<path>`: a file; a sink creates it, readable by its owner only,
//!   and never replaces one
//! - `fd:<n>`: an inherited file descriptor
//! - `cmd:<command>`: a shell command whose output is the secret (a source)
//!   or whose input receives it (a sink)

use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use crate::config::expand;
use crate::fail::{Code, Fail, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    Std,
    File(PathBuf),
    Fd(u32),
    Cmd(String),
}

impl Place {
    /// Parses a source or sink. `what` names it in messages, which never
    /// repeat a value that looks like the secret itself.
    pub fn parse(spec: &str, what: &str) -> Result<Self> {
        if spec.starts_with("inkluse-") || spec.len() > 1000 {
            return Err(Fail::usage(format!(
                "{what}: this looks like the secret itself; name where it is instead \
                 (-, file:<path>, fd:<n> or cmd:<command>), never the secret on the command line"
            )));
        }
        Ok(match spec.split_once(':') {
            _ if spec == "-" => Place::Std,
            Some(("file", p)) if !p.is_empty() => Place::File(expand(p)),
            Some(("fd", n)) => Place::Fd(
                n.parse()
                    .map_err(|_| Fail::usage(format!("{what}: fd:<n> needs a number")))?,
            ),
            Some(("cmd", c)) if !c.trim().is_empty() => Place::Cmd(c.to_owned()),
            _ => {
                return Err(Fail::usage(format!(
                    "{what}: not -, file:<path>, fd:<n> or cmd:<command>"
                )));
            }
        })
    }

    /// Reads the whole secret; surrounding whitespace is dropped. A command
    /// that exits non-zero fails with [`Code::Locked`] and its exit code as
    /// the message's last word.
    pub fn read(&self, what: &str) -> Result<Zeroizing<String>> {
        let mut raw = Zeroizing::new(Vec::new());
        let io = |e: std::io::Error| Fail::io(format!("reading {what}"), e);
        match self {
            Place::Std => {
                std::io::stdin().read_to_end(&mut raw).map_err(io)?;
            }
            Place::File(p) => {
                std::fs::File::open(p)
                    .and_then(|mut f| f.read_to_end(&mut raw))
                    .map_err(|e| Fail::io(format!("reading {what} from {}", p.display()), e))?;
            }
            Place::Fd(n) => {
                std::fs::File::open(format!("/dev/fd/{n}"))
                    .and_then(|mut f| f.read_to_end(&mut raw))
                    .map_err(io)?;
            }
            Place::Cmd(c) => {
                let mut child = Command::new("sh")
                    .arg("-c")
                    .arg(c)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::inherit())
                    .spawn()
                    .map_err(io)?;
                child
                    .stdout
                    .take()
                    .expect("piped")
                    .read_to_end(&mut raw)
                    .map_err(io)?;
                let status = child.wait().map_err(io)?;
                if !status.success() {
                    return Err(Fail::new(
                        Code::Locked,
                        match status.code() {
                            Some(n) => format!("the key command exited {n}"),
                            None => "the key command was killed".to_owned(),
                        },
                    ));
                }
            }
        }
        let text = std::str::from_utf8(&raw)
            .map_err(|_| Fail::error(format!("{what} is not text")))?
            .trim();
        if text.is_empty() {
            return Err(Fail::error(format!("{what} is empty")));
        }
        Ok(Zeroizing::new(text.to_owned()))
    }

    /// Refuses standard output on a terminal, which [`Place::write`] would
    /// refuse too: a key on a screen is a key in a scrollback buffer. Asked
    /// before something is made that could not be delivered.
    pub fn check_writable(&self, what: &str) -> Result<()> {
        if matches!(self, Place::Std) && std::io::stdout().is_terminal() {
            return Err(Fail::usage(format!(
                "refusing to print {what} on a terminal; pipe it into a command, or name a sink \
                 (file:<path>, fd:<n>, cmd:<command>)"
            )));
        }
        Ok(())
    }

    /// Writes `text` and a newline. Standard output must not be a terminal.
    pub fn write(&self, what: &str, text: &str) -> Result<()> {
        let io = |e: std::io::Error| Fail::io(format!("writing {what}"), e);
        let line = Zeroizing::new(format!("{text}\n"));
        self.check_writable(what)?;
        match self {
            Place::Std => {
                let mut out = std::io::stdout();
                out.write_all(line.as_bytes())
                    .and_then(|_| out.flush())
                    .map_err(io)
            }
            Place::File(p) => {
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(p)
                    .map_err(|e| Fail::io(format!("writing {what} to {}", p.display()), e))?;
                f.write_all(line.as_bytes())
                    .and_then(|_| f.sync_all())
                    .map_err(io)
            }
            Place::Fd(n) => std::fs::OpenOptions::new()
                .write(true)
                .open(format!("/dev/fd/{n}"))
                .and_then(|mut f| f.write_all(line.as_bytes()))
                .map_err(io),
            Place::Cmd(c) => {
                let mut child = Command::new("sh")
                    .arg("-c")
                    .arg(c)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit())
                    .spawn()
                    .map_err(io)?;
                let written = child
                    .stdin
                    .take()
                    .expect("piped")
                    .write_all(line.as_bytes());
                let status = child.wait().map_err(io)?;
                written.map_err(io)?;
                if status.success() {
                    Ok(())
                } else {
                    Err(Fail::error(format!(
                        "writing {what}: the command exited with {status}"
                    )))
                }
            }
        }
    }
}

/// The controlling terminal, for a prompt and a confirmation that standard
/// input and output may be busy with other things.
fn tty() -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| Fail::io("the terminal", e))
}

/// Asks on the terminal for a secret, without echo.
pub fn prompt(question: &str) -> Result<Zeroizing<String>> {
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
    let mut t = tty()?;
    let before = tcgetattr(&t).map_err(|e| Fail::io("the terminal", e.into()))?;
    let mut quiet = before.clone();
    quiet.local_modes.remove(LocalModes::ECHO);
    tcsetattr(&t, OptionalActions::Now, &quiet).map_err(|e| Fail::io("the terminal", e.into()))?;
    let _ = write!(t, "{question}: ");
    let mut line = Zeroizing::new(String::new());
    let read = std::io::BufReader::new(&t).read_line(&mut line);
    let _ = tcsetattr(&t, OptionalActions::Now, &before);
    let _ = writeln!(t);
    read.map_err(|e| Fail::io("reading from the terminal", e))?;
    let text = line.trim();
    if text.is_empty() {
        return Err(Fail::usage("nothing was entered"));
    }
    Ok(Zeroizing::new(text.to_owned()))
}

/// Asks on the terminal to go ahead with `what`; `yes` skips the question.
pub fn confirm(what: &str, yes: bool) -> Result<()> {
    if yes {
        return Ok(());
    }
    let mut t = tty().map_err(|_| {
        Fail::usage(format!(
            "{what}\nThere is no terminal to ask on: pass --yes"
        ))
    })?;
    let _ = write!(t, "{what}\nType yes to sign it: ");
    let mut line = String::new();
    std::io::BufReader::new(&t)
        .read_line(&mut line)
        .map_err(|e| Fail::io("reading the answer", e))?;
    if line.trim() != "yes" {
        return Err(Fail::usage("not confirmed; nothing was signed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_given_in_place_of_its_source_is_refused() {
        for spec in [
            "inkluse-read-key-1.AAAA.BBBB",
            "inkluse-archive-key-1.x.y",
            "plain",
            "file:",
            "fd:x",
        ] {
            let e = Place::parse(spec, "the read key").unwrap_err();
            assert!(!e.message.contains("AAAA"), "{e}");
        }
        assert_eq!(
            Place::parse("cmd:pass show X", "x").unwrap(),
            Place::Cmd("pass show X".into())
        );
    }

    #[test]
    fn a_failing_key_command_is_locked_and_names_its_exit_code() {
        let e = Place::Cmd("exit 5".into())
            .read("the read key")
            .unwrap_err();
        assert_eq!(e.code, Code::Locked);
        assert!(e.message.ends_with("exited 5"), "{e}");
    }
}
