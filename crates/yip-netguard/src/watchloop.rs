//! The `killswitch watch` loop, apart from what each pass does, so its
//! timing and failure handling are unit tested.
//!
//! * The kill-switch pass runs on the calling thread: at start, on every
//!   nftables event, after each (re)start of the event source (see
//!   [`RECHECKS_AFTER_START`]), one second after a pass that raised an
//!   alert, and every `interval` otherwise.
//! * A panic in the kill-switch pass is not caught here: it ends [`run`],
//!   and the caller ends the process so the service manager restarts it.
//!   Nothing waits for the DNS thread.
//! * DNS upkeep runs on a detached thread of its own, so a hung D-Bus or
//!   nmcli call never delays a re-arm. If it panics, the panic is logged and
//!   the thread is started again after `interval`.
//! * If the event source's thread stops (its channel disconnects), that is
//!   logged, the kill switch is checked, and the source is started again.

use crate::nftwatch::Event;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Extra passes after the event source (re)starts: `Started` is sent when
/// `nft monitor` has been spawned, which is before it is subscribed, so a
/// flush in that moment would otherwise wait for the poll.
pub const RECHECKS_AFTER_START: [Duration; 2] =
    [Duration::from_millis(250), Duration::from_secs(1)];

/// When a pass that raised an alert (a lock it could not take, a failed
/// re-arm) is tried again.
pub const RETRY_AFTER_ALERT: Duration = crate::ops::RETRY_AFTER_FAILED_REARM;

/// How often the same "event source ended" message is logged again.
pub const ENDED_LOG_EVERY: Duration = Duration::from_secs(60);

/// What [`run`] needs from its caller.
pub struct Loop<K, D, S, L, Stop>
where
    K: FnMut() -> Vec<String>,
    D: Fn() + Send + Sync + 'static,
    S: Fn(Sender<Event>),
    L: Fn(&str) + Clone + Send + 'static,
    Stop: Fn() -> bool,
{
    /// The poll interval.
    pub interval: Duration,
    /// One kill-switch pass; returns what to log (lines starting with
    /// `ALERT:` schedule a retry).
    pub kill_pass: K,
    /// One DNS upkeep pass, run every `interval` on its own thread.
    pub dns_pass: Arc<D>,
    /// Starts the event source, sending to the given channel.
    pub spawn_events: S,
    /// Writes a log line.
    pub log: L,
    /// Tests only: returns true to end the loop.
    pub stop: Stop,
}

/// Runs the watch loop until `stop` (tests) or a panic in `kill_pass`.
pub fn run<K, D, S, L, Stop>(mut l: Loop<K, D, S, L, Stop>)
where
    K: FnMut() -> Vec<String>,
    D: Fn() + Send + Sync + 'static,
    S: Fn(Sender<Event>),
    L: Fn(&str) + Clone + Send + 'static,
    Stop: Fn() -> bool,
{
    spawn_dns(l.dns_pass.clone(), l.interval, l.log.clone());
    let mut rx = start_events(&l.spawn_events);
    // Subscribe first, then check: wait (briefly) for the source to start.
    let mut due: Vec<Instant> = Vec::new();
    match rx.recv_timeout(Duration::from_secs(1)) {
        Ok(Event::SourceEnded(why)) => (l.log)(&format!("{why}; polling and retrying")),
        Ok(_) => {}
        Err(_) => {}
    }
    schedule_rechecks(&mut due);
    let mut last_ended: Option<(String, Instant)> = None;
    let mut last_stopped: Option<Instant> = None;
    loop {
        let lines = (l.kill_pass)();
        let mut alerted = false;
        for line in &lines {
            alerted |= line.starts_with("ALERT:");
            (l.log)(line);
        }
        // Checked after the pass, before a wait that may be the whole poll.
        if (l.stop)() {
            return;
        }
        let now = Instant::now();
        due.retain(|t| *t > now);
        if alerted {
            due.push(now + RETRY_AFTER_ALERT);
        }
        let wait = due
            .iter()
            .map(|t| t.saturating_duration_since(now))
            .min()
            .map_or(l.interval, |d| d.min(l.interval));
        match rx.recv_timeout(wait) {
            Ok(first) => {
                for ev in std::iter::once(first).chain(rx.try_iter()) {
                    match ev {
                        Event::Started => schedule_rechecks(&mut due),
                        Event::SourceEnded(why) => {
                            // A source that keeps failing (every second) is
                            // logged once a minute, not every time.
                            let now = Instant::now();
                            let repeat = last_ended.as_ref().is_some_and(|(w, t)| {
                                *w == why && now.duration_since(*t) < ENDED_LOG_EVERY
                            });
                            if !repeat {
                                (l.log)(&format!(
                                    "{why}; checking now, starting it again in {:?}, polling meanwhile",
                                    crate::nftwatch::RESTART_DELAY
                                ));
                                last_ended = Some((why, now));
                            }
                        }
                        Event::Changed => {}
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                // Its thread is gone. Start it again after a short wait (not
                // in a tight loop if it dies at once), then check.
                let now = Instant::now();
                if last_stopped.is_none_or(|t| now.duration_since(t) >= ENDED_LOG_EVERY) {
                    (l.log)(
                        "ALERT: the nftables event source stopped; starting it again and checking",
                    );
                    last_stopped = Some(now);
                }
                std::thread::sleep(crate::nftwatch::RESTART_DELAY.min(wait));
                rx = start_events(&l.spawn_events);
            }
        }
    }
}

fn start_events(spawn: &impl Fn(Sender<Event>)) -> Receiver<Event> {
    let (tx, rx) = std::sync::mpsc::channel();
    spawn(tx);
    rx
}

fn schedule_rechecks(due: &mut Vec<Instant>) {
    let now = Instant::now();
    due.extend(RECHECKS_AFTER_START.iter().map(|d| now + *d));
}

/// DNS upkeep on a detached thread, started again after a panic.
fn spawn_dns<D, L>(dns: Arc<D>, interval: Duration, log: L)
where
    D: Fn() + Send + Sync + 'static,
    L: Fn(&str) + Send + 'static,
{
    std::thread::spawn(move || loop {
        let d = dns.clone();
        let worker = std::thread::spawn(move || loop {
            d();
            std::thread::sleep(interval);
        });
        if worker.join().is_err() {
            log("ALERT: the DNS upkeep panicked; starting it again");
            std::thread::sleep(interval);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    type Log = Arc<Mutex<Vec<String>>>;

    /// An event source that sends nothing and keeps its channel open.
    fn quiet_source(tx: Sender<Event>) {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(3600));
            drop(tx);
        });
    }

    fn logger(log: &Log) -> impl Fn(&str) + Clone + Send + 'static {
        let log = log.clone();
        move |l: &str| log.lock().unwrap().push(l.to_string())
    }

    /// A panic in the kill-switch pass ends the loop at once, although the
    /// DNS thread never ends: the caller can then end the process.
    #[test]
    fn a_kill_switch_panic_ends_the_loop() {
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let r = std::panic::catch_unwind(|| {
                run(Loop {
                    interval: Duration::from_millis(20),
                    kill_pass: || -> Vec<String> { panic!("boom") },
                    dns_pass: Arc::new(|| std::thread::sleep(Duration::from_millis(5))),
                    spawn_events: quiet_source,
                    log: |_: &str| {},
                    stop: || false,
                })
            });
            done_tx.send(r.is_err()).unwrap();
        });
        assert!(
            done_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            "the panic must end the loop"
        );
    }

    /// A panic in the DNS upkeep is logged and the upkeep starts again; the
    /// kill-switch passes keep running.
    #[test]
    fn a_dns_panic_is_logged_and_restarted() {
        let log: Log = Arc::default();
        let dns_runs = Arc::new(AtomicUsize::new(0));
        let passes = Arc::new(AtomicUsize::new(0));
        let (d, p) = (dns_runs.clone(), passes.clone());
        let stop_log = log.clone();
        let stop_passes = passes.clone();
        run(Loop {
            interval: Duration::from_millis(20),
            kill_pass: move || {
                p.fetch_add(1, Ordering::SeqCst);
                Vec::new()
            },
            dns_pass: Arc::new(move || {
                if d.fetch_add(1, Ordering::SeqCst) < 2 {
                    panic!("dns boom");
                }
            }),
            spawn_events: quiet_source,
            log: logger(&log),
            stop: move || {
                stop_log
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|l| l.contains("DNS upkeep panicked"))
                    .count()
                    >= 2
                    && dns_runs.load(Ordering::SeqCst) >= 4
                    && stop_passes.load(Ordering::SeqCst) > 2
            },
        });
        assert!(passes.load(Ordering::SeqCst) > 2);
    }

    /// After the source starts, passes follow at about 250 ms and 1 s even
    /// with no event and a long poll: a flush between spawning `nft monitor`
    /// and its subscription is caught then.
    #[test]
    fn rechecks_follow_each_start() {
        let times = Arc::new(Mutex::new(Vec::new()));
        let t = times.clone();
        let t0 = Instant::now();
        let stop_t = times.clone();
        run(Loop {
            interval: Duration::from_secs(600),
            kill_pass: move || {
                t.lock().unwrap().push(t0.elapsed());
                Vec::new()
            },
            dns_pass: Arc::new(|| {}),
            spawn_events: |tx: Sender<Event>| {
                // Keep the sender alive, as the real source does.
                std::thread::spawn(move || {
                    tx.send(Event::Started).unwrap();
                    std::thread::sleep(Duration::from_secs(3600));
                });
            },
            log: |_: &str| {},
            stop: move || stop_t.lock().unwrap().len() >= 3,
        });
        let times = times.lock().unwrap();
        assert!(times[0] < Duration::from_millis(200), "{times:?}");
        assert!(times[1] >= Duration::from_millis(240), "{times:?}");
        assert!(times[2] >= Duration::from_millis(990), "{times:?}");
        assert!(times[2] < Duration::from_secs(5), "{times:?}");
    }

    /// A source whose thread stops is started again; an alert is retried
    /// after a second. Passes: at start, after the restart (alert), the 1 s
    /// recheck, and the retry; the poll (600 s) is never reached.
    #[test]
    fn events_alerts_and_a_stopped_source() {
        let starts = Arc::new(AtomicUsize::new(0));
        let passes = Arc::new(AtomicUsize::new(0));
        let log: Log = Arc::default();
        let (s, p) = (starts.clone(), passes.clone());
        let t0 = Instant::now();
        let stop_p = passes.clone();
        run(Loop {
            interval: Duration::from_secs(600),
            kill_pass: move || {
                let n = p.fetch_add(1, Ordering::SeqCst);
                // The second pass (after the source restarted, ~0.3 s)
                // alerts: its retry at ~1.3 s is apart from the 1 s recheck.
                if n == 1 {
                    vec!["ALERT: cannot take the kill-switch lock".into()]
                } else {
                    Vec::new()
                }
            },
            dns_pass: Arc::new(|| {}),
            spawn_events: move |tx: Sender<Event>| {
                // First source: one change, then its thread ends (sender
                // dropped). The second keeps running.
                let n = s.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    if n == 0 {
                        std::thread::sleep(Duration::from_millis(50));
                        let _ = tx.send(Event::Changed);
                    } else {
                        std::thread::sleep(Duration::from_secs(3600));
                        drop(tx);
                    }
                });
            },
            log: logger(&log),
            stop: move || stop_p.load(Ordering::SeqCst) >= 4,
        });
        assert!(t0.elapsed() < Duration::from_secs(5));
        assert_eq!(starts.load(Ordering::SeqCst), 2, "started again");
        assert!(log
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("event source stopped")));
    }
}
