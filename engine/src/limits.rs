//! What the guest may write to the host's disk through its shared folders: how much in one run
//! (`--disk-write-total`) and how fast (`--disk-write-rate`), all folders together.
//!
//! The total counts the bytes of every write, those over old data too, and removing files gives
//! nothing back: it bounds what this machine's disk is made to do. A write that crosses it is cut
//! short, as on a full disk, the next one is ENOSPC, and `df` shows what is left.
//!
//! The devices are answered on the machine's main thread, which must never sleep: a write that
//! comes too soon is kept by its device (fs.rs) until the time [`Rate::take`] gave it, and
//! [`Alarm`] wakes the machine then. Everything else goes on meanwhile. (The writing process
//! cannot be killed that long, as on a slow disk: hence the smallest rate.)
//!
//! And what it may move through the network ([`NetLimits`]): bytes in one run, both ways together
//! (`--network-total`), and per second each way (`--network-download-rate`, `-upload-rate`). What
//! counts is what the guest sends and gets: its sockets' data (net.rs), the request API's
//! requests and answers (http.rs), its DNS questions and pings, whoever is at the other end (this
//! computer too); not the packets' headers or a VPN's own. Threads of the connections' own wait
//! for the rate here, so the other end is held back as by a slow line. When the total is used up,
//! every connection ends at once and no new one is made.
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};

use crate::machine::Waker;

/// The smallest total and the smallest rate.
const SMALLEST: u64 = 1 << 20;

/// The smallest rate of the network.
const SLOWEST: u64 = 10 << 10;

pub fn check_network_rate(bytes: u64) -> Result<u64> {
    if bytes < SLOWEST {
        bail!("the rate must be at least 10K a second");
    }
    Ok(bytes)
}

pub fn check(bytes: u64) -> Result<u64> {
    if bytes < SMALLEST {
        bail!("the limit must be at least 1M");
    }
    Ok(bytes)
}

/// How far ahead of its rate one may get after a pause. More than a wakeup's delay on a busy
/// machine, or the rate would not be reached.
const AHEAD: Duration = Duration::from_millis(100);

/// So many bytes a second. Whoever takes some gets the time from which they may move them; the
/// next one's is later by as long as these need. So nobody is passed over, nothing is lost to
/// late wakeups (the times do not depend on them), and pieces of any size do.
pub struct Rate {
    per_second: u64,
    /// When all that was taken so far is through.
    through: Mutex<Instant>,
}

impl Rate {
    pub fn new(per_second: u64) -> Rate {
        Rate { per_second: per_second.max(1), through: Mutex::new(Instant::now()) }
    }

    pub fn take(&self, bytes: u64) -> Instant {
        self.take_at(Instant::now(), bytes)
    }

    /// Waits until so many bytes may move.
    fn pass(&self, bytes: usize) {
        std::thread::sleep(self.take(bytes as u64).saturating_duration_since(Instant::now()));
    }

    /// How much to move at once, for others not to wait long: 50 ms' worth.
    fn piece(&self) -> usize {
        (self.per_second / 20).clamp(1400, 64 * 1024) as usize
    }

    fn take_at(&self, now: Instant, bytes: u64) -> Instant {
        let mut through = self.through.lock().unwrap();
        let from = (*through).max(now);
        *through = from + Duration::from_secs_f64(bytes as f64 / self.per_second as f64);
        from.checked_sub(AHEAD).unwrap_or(now).max(now)
    }
}

/// Wakes the machine at given times, which come in order.
struct Alarm(Sender<Instant>);

impl Alarm {
    fn new(waker: Waker) -> Alarm {
        let (sender, times) = channel::<Instant>();
        std::thread::spawn(move || {
            for time in times {
                std::thread::sleep(time.saturating_duration_since(Instant::now()));
                waker.wake();
            }
        });
        Alarm(sender)
    }
}

/// So many bytes, once.
struct Total {
    most: Option<u64>,
    used: Mutex<u64>,
}

impl Total {
    fn new(most: Option<u64>) -> Total {
        Total { most, used: Mutex::new(0) }
    }

    /// Counts as many of these as are left: how many, and whether they were the last.
    fn count(&self, bytes: u64) -> (u64, bool) {
        let Some(most) = self.most else { return (bytes, false) };
        let mut used = self.used.lock().unwrap();
        let left = most - *used;
        let granted = bytes.min(left);
        *used += granted;
        (granted, left > 0 && granted == left)
    }

    fn left(&self) -> Option<u64> {
        self.most.map(|most| most - *self.used.lock().unwrap())
    }
}

/// The limits on the shared folders' writes.
pub struct DiskWrites {
    total: Total,
    rate: Option<Rate>,
    alarm: Mutex<Option<Alarm>>,
}

impl DiskWrites {
    /// `None` when nothing is limited.
    pub fn new(total: Option<u64>, rate: Option<u64>) -> Option<Arc<DiskWrites>> {
        (total.is_some() || rate.is_some()).then(|| {
            Arc::new(DiskWrites { total: Total::new(total), rate: rate.map(Rate::new), alarm: Mutex::new(None) })
        })
    }

    pub fn attach_waker(&self, waker: Waker) {
        if self.rate.is_some() {
            self.alarm.lock().unwrap().get_or_insert_with(|| Alarm::new(waker));
        }
    }

    /// When a write of so many bytes may be done: `None` for now. Else the machine is woken then.
    pub fn wait(&self, bytes: u64) -> Option<Instant> {
        let time = self.rate.as_ref()?.take(bytes);
        if time <= Instant::now() {
            return None;
        }
        if let Some(alarm) = &*self.alarm.lock().unwrap() {
            let _ = alarm.0.send(time);
        }
        Some(time)
    }

    /// How many of these bytes may still be written; they count as written.
    pub fn count(&self, bytes: u64) -> u64 {
        let (granted, last) = self.total.count(bytes);
        if last {
            crate::host_notice(format!(
                "[collabo-core] the guest has written all it may to the shared folders ({} MB, --disk-write-total): \
                 no space left there until the next start",
                self.total.most.unwrap_or(0) >> 20
            ));
        }
        granted
    }

    /// The total and what is left of it.
    pub fn space(&self) -> Option<(u64, u64)> {
        Some((self.total.most?, self.total.left()?))
    }
}

impl std::fmt::Debug for NetLimits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NetLimits")
    }
}

/// What the guest is told of a network limit that is used up.
pub const USED_UP: &str = "the network data limit is used up";

/// The limits on the guest's network.
pub struct NetLimits {
    total: Total,
    download: Option<Rate>,
    upload: Option<Rate>,
    /// Called when the total is used up: ends the connections.
    end: Mutex<Vec<Box<dyn Fn() + Send>>>,
}

impl NetLimits {
    /// `None` when nothing is limited.
    pub fn new(total: Option<u64>, download: Option<u64>, upload: Option<u64>) -> Option<Arc<NetLimits>> {
        (total.is_some() || download.is_some() || upload.is_some()).then(|| {
            Arc::new(NetLimits {
                total: Total::new(total),
                download: download.map(Rate::new),
                upload: upload.map(Rate::new),
                end: Mutex::new(Vec::new()),
            })
        })
    }

    pub fn at_the_end(&self, end: impl Fn() + Send + 'static) {
        self.end.lock().unwrap().push(Box::new(end));
    }

    /// The most to read from a connection, and to write to one, at once.
    pub fn pieces(&self) -> (usize, usize) {
        let piece = |rate: &Option<Rate>| rate.as_ref().map_or(usize::MAX, Rate::piece);
        (piece(&self.download), piece(&self.upload))
    }

    /// Bytes that came for the guest: waits for their turn. False: they are not the guest's any
    /// more, and its connections have ended.
    pub fn downloaded(&self, bytes: usize) -> bool {
        self.moved(&self.download, bytes)
    }

    /// The same before the guest's bytes are sent.
    pub fn uploading(&self, bytes: usize) -> bool {
        self.moved(&self.upload, bytes)
    }

    fn moved(&self, rate: &Option<Rate>, bytes: usize) -> bool {
        if let Some(rate) = rate {
            rate.pass(bytes);
        }
        self.count(bytes)
    }

    /// Counts bytes no rate holds back (DNS, pings).
    pub fn count(&self, bytes: usize) -> bool {
        let (granted, last) = self.total.count(bytes as u64);
        if last {
            crate::host_notice(format!(
                "[collabo-core] the guest has moved all it may through the network ({} MB, --network-total): \
                 its connections end, and no new ones are made until the next start",
                self.total.most.unwrap_or(0) >> 20
            ));
        }
        // (The last bytes that fit exactly still arrive: what comes after them ends it.)
        let whole = granted == bytes as u64;
        if !whole {
            self.end.lock().unwrap().iter().for_each(|end| end());
        }
        whole
    }

    pub fn used_up(&self) -> bool {
        self.total.left() == Some(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rate_is_kept_whatever_the_pieces_and_the_pauses() {
        let start = Instant::now();
        for piece in [1000u64, 100_000, 3_000_000] {
            let rate = Rate { per_second: 1_000_000, through: Mutex::new(start) };
            // each piece is taken when the one before was allowed, late by 20 ms
            let (mut now, mut moved) = (start, 0);
            while moved < 9_000_000 {
                now = rate.take_at(now, piece) + Duration::from_millis(if piece > 1000 { 20 } else { 0 });
                moved += piece;
            }
            let ideal = Duration::from_micros(moved - piece);
            let took = now - start;
            assert!(took + AHEAD >= ideal && took <= ideal + Duration::from_millis(50), "{piece}: {took:?} for {ideal:?}");
            // a pause is no credit beyond AHEAD
            let later = now + Duration::from_secs(60);
            assert_eq!(rate.take_at(later, 500_000), later);
            assert_eq!(rate.take_at(later, 1), later + Duration::from_millis(400));
        }
    }

    #[test]
    fn those_who_wait_get_their_turn_in_order() {
        let now = Instant::now();
        let rate = Rate { per_second: 1000, through: Mutex::new(now) };
        let times: Vec<_> = (0..5).map(|_| rate.take_at(now, 1000)).collect();
        assert_eq!(times[0], now);
        assert_eq!(times[4], now + Duration::from_millis(3900));
        assert!(times.windows(2).all(|two| two[0] < two[1]));
    }

    #[test]
    fn the_total_is_exact() {
        assert!(DiskWrites::new(None, None).is_none());
        let writes = DiskWrites::new(Some(1000), None).unwrap();
        assert_eq!((writes.count(600), writes.count(600), writes.count(1)), (600, 400, 0));
        assert_eq!(writes.space(), Some((1000, 0)));
        assert!(writes.wait(1 << 30).is_none());
        assert!(check(1).is_err() && check(1 << 20).is_ok());
    }

    #[test]
    fn the_networks_total_is_both_ways_and_ends_the_connections() {
        assert!(NetLimits::new(None, None, None).is_none());
        let limits = NetLimits::new(Some(1000), None, Some(1 << 20)).unwrap();
        let ended = Arc::new(Mutex::new(0));
        let count = ended.clone();
        limits.at_the_end(move || *count.lock().unwrap() += 1);
        assert_eq!(limits.pieces(), (usize::MAX, (1 << 20) / 20));
        assert!(limits.downloaded(400) && limits.uploading(600) && limits.used_up());
        assert_eq!(*ended.lock().unwrap(), 0);
        assert!(!limits.downloaded(1));
        assert_eq!(*ended.lock().unwrap(), 1);
        assert!(!NetLimits::new(None, Some(1 << 20), None).unwrap().used_up());
    }
}
