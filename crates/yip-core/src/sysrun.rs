//! Running system tools (`systemctl`, `nft`, `resolvectl`, `ip`, ...) behind a
//! trait, so the upgrade coordinator and `doctor` can be tested without root.

use crate::errors::YipError;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// What a finished command printed and how it exited.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CmdOutput {
    /// Exit code; `None` when the process was killed by a signal or timed out.
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOutput {
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            code: Some(0),
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    pub fn failed(code: i32, stderr: impl Into<String>) -> Self {
        Self {
            code: Some(code),
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }

    pub fn success(&self) -> bool {
        self.code == Some(0)
    }

    /// The output, or an error naming the command and its stderr.
    pub fn into_result(self, what: &str) -> Result<CmdOutput, YipError> {
        if self.success() {
            Ok(self)
        } else {
            Err(YipError::Io(format!(
                "{what} failed (exit {}): {}",
                self.code
                    .map_or_else(|| "signal/timeout".to_string(), |c| c.to_string()),
                self.stderr.trim()
            )))
        }
    }
}

/// Runs a program with arguments and optional stdin.
pub trait CommandRunner: Send + Sync {
    fn run_with_input(
        &self,
        program: &str,
        args: &[&str],
        stdin: Option<&str>,
    ) -> Result<CmdOutput, YipError>;

    fn run(&self, program: &str, args: &[&str]) -> Result<CmdOutput, YipError> {
        self.run_with_input(program, args, None)
    }

    /// Runs a program that must never be killed half-way, such as a package
    /// manager installing a package: no time limit, and its output goes to
    /// this process's stderr as it runs, so the user sees the progress (and
    /// stdout stays free for `--json`). Returns only once it has exited.
    /// The default (test runners) is [`CommandRunner::run`].
    fn run_unbounded(&self, program: &str, args: &[&str]) -> Result<CmdOutput, YipError> {
        self.run(program, args)
    }
}

/// Runs real processes, killing any that outlive `timeout`.
#[derive(Debug, Clone)]
pub struct SystemRunner {
    pub timeout: Duration,
}

impl Default for SystemRunner {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
        }
    }
}

impl CommandRunner for SystemRunner {
    fn run_with_input(
        &self,
        program: &str,
        args: &[&str],
        stdin: Option<&str>,
    ) -> Result<CmdOutput, YipError> {
        let spawn = || {
            Command::new(program)
                .args(args)
                .stdin(if stdin.is_some() {
                    Stdio::piped()
                } else {
                    Stdio::null()
                })
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                // A stable, parseable locale for tool output.
                .env("LC_ALL", "C")
                .spawn()
        };
        // A just-installed binary can be briefly busy (ETXTBSY) while another
        // thread's fork still holds the write descriptor: retry.
        let mut tries = 0;
        let mut child = loop {
            match spawn() {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 50 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(10));
                }
                r => break r.map_err(|e| YipError::Io(format!("cannot run {program}: {e}")))?,
            }
        };

        if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(input.as_bytes())
                .map_err(|e| YipError::Io(format!("writing stdin of {program}: {e}")))?;
        }

        // Drain the pipes on threads so a chatty child cannot block on a full pipe.
        let mut out_pipe = child.stdout.take();
        let mut err_pipe = child.stderr.take();
        let out_t = std::thread::spawn(move || {
            let mut s = String::new();
            if let Some(p) = out_pipe.as_mut() {
                let _ = p.read_to_string(&mut s);
            }
            s
        });
        let err_t = std::thread::spawn(move || {
            let mut s = String::new();
            if let Some(p) = err_pipe.as_mut() {
                let _ = p.read_to_string(&mut s);
            }
            s
        });

        let deadline = Instant::now() + self.timeout;
        let code = loop {
            match child.try_wait()? {
                Some(status) => break status.code(),
                None if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                None => std::thread::sleep(Duration::from_millis(5)),
            }
        };
        let stdout = out_t.join().unwrap_or_default();
        let mut stderr = err_t.join().unwrap_or_default();
        if code.is_none() && stderr.is_empty() {
            stderr = format!("{program} timed out or was killed");
        }
        Ok(CmdOutput {
            code,
            stdout,
            stderr,
        })
    }

    fn run_unbounded(&self, program: &str, args: &[&str]) -> Result<CmdOutput, YipError> {
        let status = Self::spawn_unbounded(program, args)
            .map_err(|e| YipError::Io(format!("cannot run {program}: {e}")))?;
        Ok(CmdOutput {
            code: status.code(),
            stdout: String::new(),
            stderr: if status.success() {
                String::new()
            } else {
                format!("{program} {status}; its output is above")
            },
        })
    }
}

impl SystemRunner {
    fn spawn_unbounded(program: &str, args: &[&str]) -> std::io::Result<std::process::ExitStatus> {
        let mut cmd = Command::new(program);
        cmd.args(args).stdin(Stdio::null()).env("LC_ALL", "C");
        // Both streams to our stderr: shown live, and stdout stays clean.
        #[cfg(unix)]
        {
            use std::os::fd::AsFd;
            cmd.stdout(Stdio::from(std::io::stderr().as_fd().try_clone_to_owned()?));
        }
        cmd.stderr(Stdio::inherit());
        cmd.status()
    }
}

/// A scripted runner for tests: answers each call from a closure and records it.
#[cfg(all(test, unix))]
pub(crate) mod fake {
    use super::*;
    use std::sync::Mutex;

    type Responder = dyn Fn(&str, &[&str], Option<&str>) -> CmdOutput + Send + Sync;

    pub(crate) struct FakeRunner {
        pub calls: Mutex<Vec<String>>,
        responder: Box<Responder>,
    }

    impl FakeRunner {
        pub(crate) fn new(
            f: impl Fn(&str, &[&str], Option<&str>) -> CmdOutput + Send + Sync + 'static,
        ) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                responder: Box::new(f),
            }
        }

        pub(crate) fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl CommandRunner for FakeRunner {
        fn run_with_input(
            &self,
            program: &str,
            args: &[&str],
            stdin: Option<&str>,
        ) -> Result<CmdOutput, YipError> {
            let line = std::iter::once(program)
                .chain(args.iter().copied())
                .collect::<Vec<_>>()
                .join(" ");
            self.calls.lock().unwrap().push(line);
            Ok((self.responder)(program, args, stdin))
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn system_runner_captures_output_and_exit_code() {
        let r = SystemRunner::default();
        let out = r
            .run("sh", &["-c", "echo hi; echo err >&2; exit 3"])
            .unwrap();
        assert_eq!(out.code, Some(3));
        assert_eq!(out.stdout, "hi\n");
        assert_eq!(out.stderr, "err\n");
        assert!(!out.success());
        let e = out.into_result("sh").unwrap_err();
        assert!(e.to_string().contains("exit 3"));
    }

    #[test]
    fn system_runner_feeds_stdin() {
        let r = SystemRunner::default();
        let out = r.run_with_input("cat", &[], Some("abc")).unwrap();
        assert!(out.success());
        assert_eq!(out.stdout, "abc");
        assert_eq!(out.clone().into_result("cat").unwrap(), out);
    }

    #[test]
    fn system_runner_kills_on_timeout() {
        let r = SystemRunner {
            timeout: Duration::from_millis(100),
        };
        let t = Instant::now();
        let out = r.run("sleep", &["5"]).unwrap();
        assert!(t.elapsed() < Duration::from_secs(3));
        assert_eq!(out.code, None);
        assert!(out.stderr.contains("timed out"));
        assert!(out
            .into_result("sleep")
            .unwrap_err()
            .to_string()
            .contains("signal/timeout"));
    }

    /// No time limit: a run longer than the runner's timeout is not killed.
    #[test]
    fn unbounded_runs_are_not_killed() {
        let r = SystemRunner {
            timeout: Duration::from_millis(100),
        };
        let t = Instant::now();
        let out = r.run_unbounded("sh", &["-c", "sleep 0.5; exit 4"]).unwrap();
        assert!(t.elapsed() >= Duration::from_millis(450));
        assert_eq!(out.code, Some(4));
        assert!(out.stderr.contains("output is above"), "{}", out.stderr);
        assert!(r.run_unbounded("true", &[]).unwrap().success());
        assert!(r
            .run_unbounded("/nonexistent/yip-no-such-tool", &[])
            .is_err());
    }

    #[test]
    fn system_runner_reports_missing_program() {
        let r = SystemRunner::default();
        assert!(r.run("/nonexistent/yip-no-such-tool", &[]).is_err());
    }

    #[test]
    fn cmd_output_constructors() {
        assert!(CmdOutput::ok("x").success());
        let f = CmdOutput::failed(2, "bad");
        assert_eq!(f.code, Some(2));
        assert_eq!(f.stderr, "bad");
    }
}
