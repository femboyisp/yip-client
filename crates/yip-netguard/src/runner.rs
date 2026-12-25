//! Running system commands (`nft`, `ip`, `nmcli`) behind a trait, so the
//! callers can be tested with a recording fake.

use crate::{NetguardError, Result};
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Mutex;

/// How long one `nft`, `ip` or `nmcli` run may take before it is killed.
pub const COMMAND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// What a finished command produced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Output {
    /// Exit status; -1 when the process was killed by a signal.
    pub status: i32,
    /// Standard output.
    pub stdout: String,
    /// Standard error.
    pub stderr: String,
}

impl Output {
    /// A successful run with the given standard output.
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            status: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    /// A failed run with the given status and standard error.
    pub fn fail(status: i32, stderr: impl Into<String>) -> Self {
        Self {
            status,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }

    /// Whether the command exited with status 0.
    pub fn success(&self) -> bool {
        self.status == 0
    }
}

/// Runs a program with arguments and optional standard input.
pub trait CommandRunner {
    /// Runs `program` with `args`, feeding `stdin` if given. An `Err` means
    /// the program could not be started; a failed exit is an `Ok` [`Output`].
    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> Result<Output>;

    /// Like [`CommandRunner::run`], but turns a non-zero exit into an error.
    fn run_checked(&self, program: &str, args: &[String], stdin: Option<&str>) -> Result<Output> {
        let out = self.run(program, args, stdin)?;
        if out.success() {
            Ok(out)
        } else {
            Err(NetguardError::Command {
                program: describe(program, args),
                status: out.status,
                stderr: out.stderr.trim().to_string(),
            })
        }
    }
}

fn describe(program: &str, args: &[String]) -> String {
    let mut s = program.to_string();
    for a in args.iter().take(4) {
        s.push(' ');
        s.push_str(a);
    }
    s
}

/// Runs real processes.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> Result<Output> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("LC_ALL", "C");
        let mut child = cmd.spawn()?;
        if let Some(input) = stdin {
            if let Some(mut pipe) = child.stdin.take() {
                pipe.write_all(input.as_bytes())?;
            }
        }
        // Read both pipes while waiting, so a chatty child cannot fill one
        // and stall; give up on a child that hangs.
        let reader = |p: Option<Box<dyn std::io::Read + Send>>| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                if let Some(mut p) = p {
                    let _ = std::io::Read::read_to_end(&mut p, &mut buf);
                }
                buf
            })
        };
        let out_t = reader(child.stdout.take().map(|p| Box::new(p) as _));
        let err_t = reader(child.stderr.take().map(|p| Box::new(p) as _));
        let deadline = std::time::Instant::now() + COMMAND_TIMEOUT;
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break Some(st);
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let stdout = out_t.join().unwrap_or_default();
        let stderr = err_t.join().unwrap_or_default();
        let Some(status) = status else {
            return Err(NetguardError::Command {
                program: describe(program, args),
                status: -1,
                stderr: format!(
                    "killed after {}s without finishing",
                    COMMAND_TIMEOUT.as_secs()
                ),
            });
        };
        Ok(Output {
            status: status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }
}

/// One recorded invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    /// The program.
    pub program: String,
    /// Its arguments.
    pub args: Vec<String>,
    /// What was written to its standard input.
    pub stdin: Option<String>,
}

impl Invocation {
    /// The program and arguments joined by spaces, for assertions.
    pub fn line(&self) -> String {
        let mut s = self.program.clone();
        for a in &self.args {
            s.push(' ');
            s.push_str(a);
        }
        s
    }
}

type Responder = Box<dyn Fn(&Invocation) -> Output + Send>;

/// A fake runner that records invocations and answers from a closure.
pub struct RecordingRunner {
    calls: Mutex<Vec<Invocation>>,
    respond: Responder,
}

impl std::fmt::Debug for RecordingRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordingRunner")
            .field("calls", &self.calls())
            .finish_non_exhaustive()
    }
}

impl Default for RecordingRunner {
    fn default() -> Self {
        Self::new(|_| Output::ok(""))
    }
}

impl RecordingRunner {
    /// A fake that answers every call with `respond`.
    pub fn new(respond: impl Fn(&Invocation) -> Output + Send + 'static) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            respond: Box::new(respond),
        }
    }

    /// Everything run so far.
    pub fn calls(&self) -> Vec<Invocation> {
        self.calls.lock().map(|c| c.clone()).unwrap_or_default()
    }

    /// Everything run so far, as `program arg arg` lines.
    pub fn lines(&self) -> Vec<String> {
        self.calls().iter().map(Invocation::line).collect()
    }
}

impl CommandRunner for RecordingRunner {
    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> Result<Output> {
        let inv = Invocation {
            program: program.to_string(),
            args: args.to_vec(),
            stdin: stdin.map(ToString::to_string),
        };
        let out = (self.respond)(&inv);
        if let Ok(mut calls) = self.calls.lock() {
            calls.push(inv);
        }
        Ok(out)
    }
}

/// Builds an argument vector from string slices.
pub fn args(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| (*s).to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_runner_captures_output_status_and_stdin() {
        let out = SystemRunner
            .run(
                "sh",
                &args(&["-c", "cat; echo err >&2; exit 3"]),
                Some("hi"),
            )
            .unwrap();
        assert_eq!(out.stdout, "hi");
        assert_eq!(out.stderr.trim(), "err");
        assert_eq!(out.status, 3);
        assert!(!out.success());
    }

    #[test]
    fn run_checked_turns_failure_into_error() {
        let err = SystemRunner
            .run_checked("sh", &args(&["-c", "echo nope >&2; exit 2"]), None)
            .unwrap_err();
        match err {
            NetguardError::Command { status, stderr, .. } => {
                assert_eq!(status, 2);
                assert_eq!(stderr, "nope");
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(SystemRunner.run_checked("true", &[], None).is_ok());
    }

    #[test]
    fn missing_program_is_io_error() {
        assert!(matches!(
            SystemRunner.run("/nonexistent/yip-netguard-test", &[], None),
            Err(NetguardError::Io(_))
        ));
    }

    #[test]
    fn recording_runner_records_and_responds() {
        let r = RecordingRunner::new(|inv| {
            if inv.program == "bad" {
                Output::fail(1, "boom")
            } else {
                Output::ok("fine")
            }
        });
        assert_eq!(
            r.run("good", &args(&["a"]), Some("in")).unwrap().stdout,
            "fine"
        );
        assert!(r.run_checked("bad", &[], None).is_err());
        assert_eq!(r.lines(), vec!["good a", "bad"]);
        assert_eq!(r.calls()[0].stdin.as_deref(), Some("in"));
        assert!(format!("{r:?}").contains("RecordingRunner"));
    }
}
