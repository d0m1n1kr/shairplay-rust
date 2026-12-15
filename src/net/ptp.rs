//! Minimal PTP timing client for AirPlay 2 (Apple aPTP profile).
//!
//! Listens on UDP ports 319 (event) and 320 (general) for PTP Sync/Follow_Up/Announce
//! messages. Tracks master clock ID and computes local-to-master time offset with smoothing.
//! Ports 319/320 require root or CAP_NET_BIND_SERVICE.

// Unwired AP2 PTP timing client — implemented but not yet connected to the playout
// path; retained for future multi-room sync.
#![allow(dead_code)]

use std::sync::{Arc, RwLock};

use crate::util::now_ns;

// ---------------------------------------------------------------- the sender's clock, followed

/// The local clock playout is timed by: monotonic, in ns since the first call.
pub(crate) fn mono_ns() -> u64 {
    static BASE: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    BASE.get_or_init(std::time::Instant::now).elapsed().as_nanos() as u64
}

/// How long a clock counts after its last Follow_Up.
const FRESH_NS: u64 = 5_000_000_000;
/// A raw offset this far from a clock's estimate is another time base, not the same clock.
const JUMP_NS: u64 = 1_000_000_000;
/// An anchor this far from a clock's now (either way) is not on that clock.
const ANCHOR_FIT_NS: u64 = 60_000_000_000;
/// How long playout keeps the last offset when no clock of its time base is heard.
const HOLD_NS: u64 = 30_000_000_000;
/// How long a source's new time base is estimated before playout is carried over to it.
const SETTLE_NS: u64 = 2_500_000_000;

/// One PTP source's view of the grandmaster (airplay-ptp), and its last Announce.
struct Source {
    clock: airplay_ptp::TimingClock,
    announce: Option<airplay_ptp::Message>,
    /// When (mono_ns) its current time base began: the estimate settles over the first seconds.
    since: u64,
    /// The clock id its Follow_Ups come from: the grandmaster's own when it sends them itself.
    clock_id: u64,
}

impl Source {
    fn new(ip: std::net::IpAddr) -> Self {
        let mut clock = airplay_ptp::TimingClock::default();
        clock.follow(Some(&ip.to_string()));
        Self { clock, announce: None, since: mono_ns(), clock_id: 0 }
    }

    fn fresh(&self, now: u64) -> Option<airplay_ptp::MasterClock> {
        self.clock.current().filter(|m| now.saturating_sub(m.local_time) < FRESH_NS)
    }
}

/// Every PTP source heard, each followed on its own. An iPhone sends its own time until it has
/// taken a HomePod's, then the HomePod's, under the same clock id and with Announces that lag:
/// one estimator fed both mixes them. Playout keeps to the time base its anchor is on: the
/// sender's (SETPEERS) if the anchor fits it, else any other source's that does, such as the
/// HomePod's own.
struct Clocks {
    /// The sender, named by SETPEERS: preferred.
    peer: Option<std::net::IpAddr>,
    sources: std::collections::HashMap<std::net::IpAddr, Source>,
    /// What playout is on.
    chosen: Option<Chosen>,
    /// An anchor (time, timeline) no clock heard fitted yet, as when it comes before the
    /// sender's clock is ready: chosen for as soon as one does.
    pending: Option<(u64, u64)>,
}

/// The time base playout is on: the anchor's. A source that moves to another grandmaster's time
/// (an iPhone does, every half minute or so, as the PTP grandmaster changes, and sends no new
/// anchor) is followed on: the step between its old and new time is kept as `shift`, as
/// shairport-sync carries its anchor over on a clock change.
#[derive(Clone, Copy)]
struct Chosen {
    source: std::net::IpAddr,
    /// The anchor's time base minus the source's.
    shift: u64,
    /// The offset (on the anchor's time base) last used, and when (mono_ns).
    offset: u64,
    at: u64,
}

fn clocks() -> &'static std::sync::Mutex<Clocks> {
    static CLOCKS: std::sync::OnceLock<std::sync::Mutex<Clocks>> = std::sync::OnceLock::new();
    CLOCKS.get_or_init(|| std::sync::Mutex::new(Clocks { peer: None, sources: std::collections::HashMap::default(), chosen: None, pending: None }))
}

fn distance(a: u64, b: u64) -> u64 {
    (a.wrapping_sub(b) as i64).unsigned_abs()
}

impl Clocks {
    /// The fresh sources: the grandmasters themselves first, then the sender. A source that
    /// passes another grandmaster's time on can be far off: an iPhone puts 14 to 660 ms into the
    /// correction field of what it passes on (measured), which makes its time seem that much
    /// later, and the estimator takes the seemingly latest samples as the least delayed.
    fn candidates(&self, now: u64) -> Vec<(std::net::IpAddr, airplay_ptp::MasterClock)> {
        let mut list: Vec<_> = self.sources.iter()
            .filter_map(|(ip, s)| Some((*ip, s.fresh(now)?, s.clock_id)))
            .collect();
        list.sort_by_key(|(ip, m, clock_id)| (*clock_id != m.grandmaster_id, Some(*ip) != self.peer));
        list.into_iter().map(|(ip, m, _)| (ip, m)).collect()
    }
}

/// Prefers the clock that `peer` sends; None: none.
pub(crate) fn follow(peer: Option<std::net::IpAddr>) {
    let peer = peer.map(|ip| ip.to_canonical());
    let mut clocks = clocks().lock().unwrap();
    if clocks.peer != peer {
        tracing::info!(?peer, "PTP: following the sender's clock");
        clocks.peer = peer;
    }
}

/// grandmaster time = local time (mono_ns) + this, wrapping; None while there is no clock.
/// After an anchor: on the anchor's time base, carried over when the source changes time.
pub(crate) fn master_offset() -> Option<u64> {
    let now = mono_ns();
    let mut clocks = clocks().lock().unwrap();
    if clocks.chosen.is_none()
        && let Some((anchor_ns, timeline)) = clocks.pending
        && let Some((grandmaster, ahead_ms)) = clocks.choose(anchor_ns, timeline, now)
    {
        tracing::info!(grandmaster = format!("{grandmaster:016x}"), anchor_ahead_of_now_ms = ahead_ms, "PTP: chose the anchor's clock");
        clocks.pending = None;
    }
    let candidates = clocks.candidates(now);
    let Some(chosen) = clocks.chosen else {
        return candidates.iter().find(|(ip, _)| Some(*ip) == clocks.peer).map(|(_, m)| m.offset);
    };
    let near = |offset: u64| distance(offset, chosen.offset) < JUMP_NS;
    let own = candidates.iter().find(|(ip, _)| *ip == chosen.source).map(|(_, m)| m.offset);
    let direct = |ip: &std::net::IpAddr, m: &airplay_ptp::MasterClock| clocks.sources[ip].clock_id == m.grandmaster_id;
    // A grandmaster heard itself on the anchor's time base beats a source that passes it on.
    let better = candidates.iter()
        .find(|(ip, m)| *ip != chosen.source && direct(ip, m) && near(m.offset))
        .filter(|_| !candidates.iter().any(|(ip, m)| *ip == chosen.source && chosen.shift == 0 && direct(ip, m)));
    let next = if let Some(&(ip, m)) = better {
        tracing::info!(from = %chosen.source, to = %ip, grandmaster = format!("{:016x}", m.grandmaster_id),
                       step_ms = m.offset.wrapping_sub(chosen.offset) as i64 as f64 / 1e6,
                       "PTP: playout moved to the grandmaster's own clock");
        Some(Chosen { source: ip, shift: 0, offset: m.offset, at: now })
    } else { match own {
        // The source, still on the anchor's time base.
        Some(o) if near(o.wrapping_add(chosen.shift)) => Some(Chosen { offset: o.wrapping_add(chosen.shift), at: now, ..chosen }),
        _ => match candidates.iter().find(|(_, m)| near(m.offset)) {
            // Another source on the anchor's time base itself.
            Some(&(ip, m)) => {
                tracing::info!(from = %chosen.source, to = %ip, grandmaster = format!("{:016x}", m.grandmaster_id),
                               "PTP: the clock playout is on moved to another source");
                Some(Chosen { source: ip, shift: 0, offset: m.offset, at: now })
            }
            // The source moved to another time: carry over once its estimate has settled.
            None => match own {
                Some(o) if now.saturating_sub(clocks.sources[&chosen.source].since) >= SETTLE_NS => {
                    // chosen.offset is from at most SETTLE_NS + FRESH_NS ago: drift is negligible.
                    let shift = chosen.offset.wrapping_sub(o);
                    tracing::info!(source = %chosen.source, step_s = shift.wrapping_sub(chosen.shift) as i64 as f64 / 1e9,
                                   "PTP: the source changed time; playout carried over");
                    Some(Chosen { shift, offset: chosen.offset, at: now, ..chosen })
                }
                _ => None,
            },
        },
    } };
    match next {
        Some(c) => {
            clocks.chosen = Some(c);
            Some(c.offset)
        }
        None if now.saturating_sub(chosen.at) < HOLD_NS => Some(chosen.offset),
        None => None,
    }
}

/// A play anchor at `anchor_ns` on `timeline` (0: unnamed): picks the clock it is on, which
/// playout keeps to. For the log: that clock's grandmaster and how far the anchor lies ahead of
/// its now, in ms.
pub(crate) fn choose_for_anchor(anchor_ns: u64, timeline: u64) -> (u64, f64) {
    let now = mono_ns();
    let mut clocks = clocks().lock().unwrap();
    clocks.chosen = None;
    clocks.pending = None;
    match clocks.choose(anchor_ns, timeline, now) {
        Some(found) => found,
        None => {
            tracing::info!(heard = clocks.candidates(now).len(), "PTP: no clock heard fits the anchor yet; choosing once one does");
            clocks.pending = Some((anchor_ns, timeline));
            (0, f64::NAN)
        }
    }
}

impl Clocks {
    /// Chooses the clock the anchor is on, if one heard fits: its grandmaster and how far the
    /// anchor lies ahead of its now, in ms.
    fn choose(&mut self, anchor_ns: u64, timeline: u64, now: u64) -> Option<(u64, f64)> {
        let mut candidates = self.candidates(now);
        if timeline != 0 {
            candidates.sort_by_key(|(_, m)| m.grandmaster_id != timeline);   // stable: sender still first
        }
        let (ip, m) = candidates.into_iter().find(|(_, m)| distance(anchor_ns, m.master_time(now)) < ANCHOR_FIT_NS)?;
        if Some(ip) != self.peer {
            tracing::info!(source = %ip, "PTP: the anchor is on another source's clock than the sender's");
        }
        self.chosen = Some(Chosen { source: ip, shift: 0, offset: m.offset, at: now });
        Some((m.grandmaster_id, anchor_ns.wrapping_sub(m.master_time(now)) as i64 as f64 / 1e6))
    }
}

/// A PTP message that arrived at local time `at`.
fn feed(from: std::net::SocketAddr, data: &[u8], at: u64) {
    let source = from.ip().to_canonical();
    let Ok(message) = airplay_ptp::parse(data) else { return };
    let mut clocks = clocks().lock().unwrap();
    let is_peer = clocks.peer == Some(source);
    let entry = clocks.sources.entry(source).or_insert_with(|| Source::new(source));
    match message.kind {
        airplay_ptp::message::Kind::Announce { grandmaster_id, .. } => {
            tracing::debug!(%source, clock = format!("{:016x}", message.clock_id), grandmaster = format!("{grandmaster_id:016x}"), "PTP Announce");
            entry.announce = Some(message.clone());
        }
        airplay_ptp::message::Kind::FollowUp { precise_origin_ns } => {
            entry.clock_id = message.clock_id;
            let raw = precise_origin_ns.wrapping_add(message.correction_ns as u64).wrapping_sub(at);
            if let Some(m) = entry.clock.current()
                && distance(raw, m.offset) > JUMP_NS
            {
                // Another time base from the same source: start afresh, under its last Announce.
                tracing::info!(%source, jump_s = raw.wrapping_sub(m.offset) as i64 as f64 / 1e9, "PTP: the source's time jumped");
                *entry = Source { announce: entry.announce.take(), ..Source::new(source) };
                if let Some(announce) = &entry.announce {
                    entry.clock.receive(&source.to_string(), announce, at);
                }
            }
        }
        _ => {}
    }
    let before = entry.clock.current().map(|m| m.grandmaster_id);
    if let Some(master) = entry.clock.receive(&source.to_string(), &message, at)
        && before != Some(master.grandmaster_id)
    {
        tracing::info!(%source, sender = is_peer, grandmaster = format!("{:016x}", master.grandmaster_id),
                       source_clock = format!("{:016x}", message.clock_id), "PTP: clock ready");
    }
}

/// PTP message types (IEEE 1588).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PtpMessageType {
    /// Sync message.
    Sync = 0,
    /// Follow-up message (carries precise timestamp).
    FollowUp = 8,
    /// Announce message (master clock election).
    Announce = 11,
    /// Unrecognized message type.
    Other = 0xFF,
}

impl From<u8> for PtpMessageType {
    fn from(v: u8) -> Self {
        match v & 0x0F {
            0 => Self::Sync,
            8 => Self::FollowUp,
            11 => Self::Announce,
            _ => Self::Other,
        }
    }
}

/// Clock info shared between PTP receiver and audio pipeline.
#[derive(Debug, Clone, Default)]
pub struct PtpClockInfo {
    /// IEEE 1588 clock identity of the current master.
    pub master_clock_id: u64,
    /// Local time (ns) when offset was last calculated.
    pub local_time: u64, // ns, when offset was last calculated
    /// Add to local time to get master time (ns).
    pub offset: u64, // add to local time to get master time
    /// Local time (ns) when this master was first seen.
    pub mastership_start_time: u64, // ns
}

/// Thread-safe PTP clock state.
#[derive(Clone)]
pub struct PtpClock {
    info: Arc<RwLock<PtpClockInfo>>,
}

impl Default for PtpClock {
    fn default() -> Self {
        Self::new()
    }
}

impl PtpClock {
    /// Create a new instance with default state.
    pub fn new() -> Self {
        Self {
            info: Arc::new(RwLock::new(PtpClockInfo::default())),
        }
    }

    /// Get a snapshot of the current clock state.
    pub fn get_info(&self) -> PtpClockInfo {
        self.info.read().unwrap().clone()
    }

    /// Update the clock state with a new offset measurement.
    pub fn update(&self, clock_id: u64, local_time: u64, offset: u64, mastership_start: u64) {
        let mut info = self.info.write().unwrap();
        info.master_clock_id = clock_id;
        info.local_time = local_time;
        info.offset = offset;
        info.mastership_start_time = mastership_start;
    }

    /// Get current master time in nanoseconds.
    pub fn master_time_now(&self) -> Option<u64> {
        let info = self.info.read().unwrap();
        if info.master_clock_id == 0 {
            return None;
        }
        let now = now_ns();
        Some(now.wrapping_add(info.offset))
    }
}

/// Parse a PTP Follow_Up message and extract the preciseOriginTimestamp.
/// Returns (clock_id, precise_origin_timestamp_ns, correction_field_ns).
pub fn parse_follow_up(buf: &[u8]) -> Option<(u64, u64, i64)> {
    if buf.len() < 54 {
        return None;
    }
    let msg_type = PtpMessageType::from(buf[0]);
    if msg_type != PtpMessageType::FollowUp {
        return None;
    }

    // Clock identity: bytes 20..28
    let clock_id = u64::from_be_bytes(buf[20..28].try_into().ok()?);

    // Correction field: bytes 8..16 (signed, in units of 2^-16 ns)
    let correction_raw = i64::from_be_bytes(buf[8..16].try_into().ok()?);
    let correction_ns = correction_raw / 65536;

    // preciseOriginTimestamp: bytes 34..44 (6-byte seconds + 4-byte nanoseconds)
    let seconds_hi = u16::from_be_bytes([buf[34], buf[35]]) as u64;
    let seconds_lo = u32::from_be_bytes(buf[36..40].try_into().ok()?) as u64;
    let nanoseconds = u32::from_be_bytes(buf[40..44].try_into().ok()?) as u64;
    let seconds = (seconds_hi << 32) | seconds_lo;
    let timestamp_ns = seconds * 1_000_000_000 + nanoseconds;

    Some((
        clock_id,
        timestamp_ns.wrapping_add(correction_ns as u64),
        correction_ns,
    ))
}

/// Parse a PTP Announce message and extract the clock identity.
pub fn parse_announce(buf: &[u8]) -> Option<u64> {
    if buf.len() < 64 {
        return None;
    }
    let msg_type = PtpMessageType::from(buf[0]);
    if msg_type != PtpMessageType::Announce {
        return None;
    }
    let clock_id = u64::from_be_bytes(buf[20..28].try_into().ok()?);
    Some(clock_id)
}

/// Socket creation can report an unsupported family through an OS-specific error.
fn ipv6_unavailable(error: &std::io::Error) -> bool {
    #[cfg(unix)]
    const FAMILY_ERRORS: &[i32] = &[libc::EAFNOSUPPORT, libc::EPROTONOSUPPORT];
    #[cfg(windows)]
    const FAMILY_ERRORS: &[i32] = &[
        windows_sys::Win32::Networking::WinSock::WSAEAFNOSUPPORT,
        windows_sys::Win32::Networking::WinSock::WSAEPROTONOSUPPORT,
    ];
    #[cfg(not(any(unix, windows)))]
    const FAMILY_ERRORS: &[i32] = &[];

    matches!(
        error.kind(),
        std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
    ) || error
        .raw_os_error()
        .is_some_and(|code| FAMILY_ERRORS.contains(&code))
}

/// AirPlay 2 PTP sink: bind the PTP event (319) and general (320) ports and
/// drain the sender's clock stream. We do not discipline a clock — draining is
/// enough. With nothing bound, every PTP packet the sender emits bounces an
/// ICMPv6 port-unreachable, which the sender reads as "no PTP peer here" and
/// stalls the buffered-audio start by several seconds; accepting the packets
/// removes that stall (measured ~2.6s → ~0.5s before the type-103 SETUP).
///
/// Received messages are decoded at `debug`; the first is noted once at `info`.
/// Binds gracefully — ports <1024 may need root / `CAP_NET_BIND_SERVICE`; on bind
/// failure it logs one line and returns, leaving normal operation untouched.
/// IPv6-unspecified bind (AirPlay timing traffic is IPv6), IPv4 on hosts without IPv6. Set `SHAIRPLAY_NO_PTP`
/// to skip the bind (for A/B measuring the effect).
/// How many of the PTP ports (319, 320) this process holds now.
static PORTS_BOUND: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// How many of the PTP ports (319, 320) are bound: below 2, another program holds them and
/// this speaker can't follow the sender's clock (it plays, but not in step with others).
pub fn ptp_ports_bound() -> u8 {
    PORTS_BOUND.load(std::sync::atomic::Ordering::Relaxed)
}

pub(crate) async fn spawn_ptp_sink() {
    if std::env::var("SHAIRPLAY_NO_PTP").is_ok() {
        tracing::info!("PTP sink disabled via SHAIRPLAY_NO_PTP — expect slow AP2 connect");
        return;
    }
    // A server started again: the last one's sockets went with its runtime.
    PORTS_BOUND.store(0, std::sync::atomic::Ordering::Relaxed);
    let seen = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    for port in [319u16, 320u16] {
        let seen = seen.clone();
        // Another program may hold the port (on a phone: an app sending AirPlay itself); then
        // try again every 2 s, so that the clock is heard once it lets go.
        let first = bind_ptp(port).await;
        if first.is_ok() {
            PORTS_BOUND.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        tokio::spawn(async move {
            let mut sock = first;
            let mut warned = false;
            loop {
                match sock {
                    Ok(s) => {
                        if warned {
                            PORTS_BOUND.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            tracing::info!(port, "PTP sink: port free again, bound");
                        }
                        let mut buf = [0u8; 1024];
                        loop {
                            match s.recv_from(&mut buf).await {
                                Ok((n, from)) => {
                                    let at = mono_ns();
                                    log_ptp_packet(port, from, &buf[..n], &seen);
                                    feed(from, &buf[..n], at);
                                }
                                Err(e) => {
                                    tracing::warn!(port, "PTP sink recv error: {e}");
                                    break;
                                }
                            }
                        }
                        return;
                    }
                    Err(e) => {
                        if !warned {
                            warned = true;
                            tracing::warn!(port, error = %e, "PTP sink: cannot bind (held by another program, or ports <1024 need CAP_NET_BIND_SERVICE); trying again every 2 s");
                        }
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                        sock = bind_ptp(port).await;
                    }
                }
            }
        });
    }
    if ptp_ports_bound() > 0 {
        tracing::info!(
            ports = ptp_ports_bound(),
            "PTP sink active on 319/320 — accepting sender clock (keeps AP2 connect fast)"
        );
    }
}

async fn bind_ptp(port: u16) -> std::io::Result<tokio::net::UdpSocket> {
    match tokio::net::UdpSocket::bind((std::net::Ipv6Addr::UNSPECIFIED, port)).await {
        Err(e) if ipv6_unavailable(&e) => {
            tracing::debug!(port, error = %e, "IPv6 unavailable for PTP; binding IPv4");
            tokio::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, port)).await
        }
        r => r,
    }
}

/// Decode one inbound PTP datagram at `debug` (message type from the low nibble
/// of byte 0, domain, source, length, plus Follow_Up/Announce detail). The first
/// packet seen is noted once at `info` to confirm the sender engaged PTP.
fn log_ptp_packet(
    port: u16,
    from: std::net::SocketAddr,
    buf: &[u8],
    seen: &std::sync::atomic::AtomicBool,
) {
    if !seen.swap(true, std::sync::atomic::Ordering::Relaxed) {
        tracing::info!(%from, "PTP: receiving sender clock — AP2 timing path healthy");
    }
    let raw_type = buf.first().map(|b| b & 0x0F).unwrap_or(0xFF);
    let domain = buf.get(4).copied().unwrap_or(0);
    let name = match raw_type {
        0 => "Sync",
        1 => "Delay_Req",
        8 => "Follow_Up",
        9 => "Delay_Resp",
        11 => "Announce",
        12 => "Signaling",
        13 => "Management",
        _ => "?",
    };
    tracing::debug!(port, %from, len = buf.len(), msg = name, raw_type, domain, "PTP in");
    if let Some((clock_id, origin_ns, corr_ns)) = parse_follow_up(buf) {
        tracing::debug!(
            clock_id = format!("{clock_id:016x}"),
            origin_ns,
            corr_ns,
            "  ↳ Follow_Up"
        );
    } else if let Some(clock_id) = parse_announce(buf) {
        tracing::debug!(
            clock_id = format!("{clock_id:016x}"),
            "  ↳ Announce (grandmaster)"
        );
    }
}

/// Offset smoother matching NQPTP behavior.
pub struct OffsetSmoother {
    previous_offset: u64,
    previous_time: u64,
    mastership_start: u64,
    initialized: bool,
}

impl Default for OffsetSmoother {
    fn default() -> Self {
        Self::new()
    }
}

impl OffsetSmoother {
    /// Create a new instance with default state.
    pub fn new() -> Self {
        Self {
            previous_offset: 0,
            previous_time: 0,
            mastership_start: 0,
            initialized: false,
        }
    }

    /// Process a new offset sample. Returns the smoothed offset.
    pub fn update(&mut self, raw_offset: u64, reception_time: u64) -> u64 {
        if !self.initialized {
            self.previous_offset = raw_offset;
            self.previous_time = reception_time;
            self.mastership_start = reception_time;
            self.initialized = true;
            return raw_offset;
        }

        let jitter = raw_offset as i64 - self.previous_offset as i64;
        let mastership_time = reception_time.saturating_sub(self.mastership_start) as i64;

        let smoothed = if jitter < 0 {
            // Negative jitter: clamp and apply slowly
            let clamped = jitter.max(-2_500_000);
            if mastership_time > 1_000_000_000 {
                (self.previous_offset as i64 + clamped / 256) as u64
            } else {
                self.previous_offset
            }
        } else if mastership_time < 1_000_000_000 {
            // Early: accept positive changes quickly
            (self.previous_offset as i64 + jitter) as u64
        } else {
            // Later: smooth positive changes
            (self.previous_offset as i64 + jitter / 16) as u64
        };

        self.previous_offset = smoothed;
        self.previous_time = reception_time;
        smoothed
    }

    /// Reset the smoother to uninitialized state.
    pub fn reset(&mut self) {
        self.initialized = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_fallback_requires_unavailable_ipv6() {
        use std::io::{Error, ErrorKind};

        assert!(ipv6_unavailable(&Error::from(ErrorKind::AddrNotAvailable)));
        #[cfg(unix)]
        assert!(ipv6_unavailable(&Error::from_raw_os_error(
            libc::EAFNOSUPPORT
        )));
        #[cfg(windows)]
        assert!(ipv6_unavailable(&Error::from_raw_os_error(
            windows_sys::Win32::Networking::WinSock::WSAEAFNOSUPPORT
        )));
        for kind in [
            ErrorKind::AddrInUse,
            ErrorKind::PermissionDenied,
            ErrorKind::OutOfMemory,
        ] {
            assert!(!ipv6_unavailable(&Error::from(kind)));
        }
    }

    #[test]
    fn parse_follow_up_valid() {
        // Construct a minimal Follow_Up message (54 bytes)
        let mut buf = vec![0u8; 54];
        buf[0] = 0x08; // Follow_Up type
        // Clock identity at bytes 20..28
        buf[20..28].copy_from_slice(&0xAABBCCDD11223344u64.to_be_bytes());
        // Correction field at bytes 8..16 (0 for simplicity)
        // preciseOriginTimestamp at bytes 34..44
        // seconds_hi = 0, seconds_lo = 1000, nanoseconds = 500000000
        buf[36..40].copy_from_slice(&1000u32.to_be_bytes());
        buf[40..44].copy_from_slice(&500_000_000u32.to_be_bytes());

        let (clock_id, ts, corr) = parse_follow_up(&buf).unwrap();
        assert_eq!(clock_id, 0xAABBCCDD11223344);
        assert_eq!(ts, 1000 * 1_000_000_000 + 500_000_000);
        assert_eq!(corr, 0);
    }

    #[test]
    fn parse_announce_valid() {
        let mut buf = vec![0u8; 64];
        buf[0] = 0x0B; // Announce type
        buf[20..28].copy_from_slice(&0x1234567890ABCDEFu64.to_be_bytes());
        let clock_id = parse_announce(&buf).unwrap();
        assert_eq!(clock_id, 0x1234567890ABCDEF);
    }

    #[test]
    fn smoother_first_sample_passthrough() {
        let mut s = OffsetSmoother::new();
        let result = s.update(1_000_000, 100_000_000);
        assert_eq!(result, 1_000_000);
    }

    #[test]
    fn smoother_positive_jitter_early() {
        let mut s = OffsetSmoother::new();
        s.update(1_000_000, 0);
        // Early phase (< 1s mastership): positive jitter accepted fully
        let result = s.update(1_100_000, 500_000_000);
        assert_eq!(result, 1_100_000);
    }

    #[test]
    fn smoother_negative_jitter_clamped() {
        let mut s = OffsetSmoother::new();
        s.update(1_000_000, 0);
        // Early phase: negative jitter ignored
        let result = s.update(900_000, 500_000_000);
        assert_eq!(result, 1_000_000); // unchanged
    }

    #[test]
    fn ptp_clock_master_time() {
        let clock = PtpClock::new();
        assert!(clock.master_time_now().is_none());
        clock.update(1, now_ns(), 42, now_ns());
        let mt = clock.master_time_now().unwrap();
        assert!(mt > 42); // should be now + 42
    }
}

/// PTP-anchored audio playout timing.
/// Converts RTP timestamps to local playout times using PTP clock offset.
pub struct PtpAnchor {
    /// PTP master clock identity.
    pub clock_id: u64,
    /// RTP timestamp at the anchor point.
    pub anchor_rtp: u32,
    /// Master network time (ns) at the anchor point.
    pub anchor_network_time_ns: u64,
    /// Audio sample rate (for RTP timestamp → time conversion).
    pub sample_rate: u32,
}

impl PtpAnchor {
    /// Set anchor from SETRATEANCHORTI parameters.
    pub fn new(
        clock_id: u64,
        rtp_time: u32,
        network_secs: u64,
        network_frac: u64,
        sample_rate: u32,
    ) -> Self {
        // Convert network time to nanoseconds (frac is 64-bit fixed point, MSB = 0.5)
        let frac_ns = ((network_frac >> 32) * 1_000_000_000) >> 32;
        let network_time_ns = network_secs * 1_000_000_000 + frac_ns;
        Self {
            clock_id,
            anchor_rtp: rtp_time,
            anchor_network_time_ns: network_time_ns,
            sample_rate,
        }
    }

    /// Given a PTP clock offset, compute the local time (ns) when an RTP frame should play.
    /// `ptp_offset` = add to local time to get master time (from PtpClock).
    pub fn local_playout_time(&self, rtp_timestamp: u32, ptp_offset: u64) -> u64 {
        let frame_diff = rtp_timestamp.wrapping_sub(self.anchor_rtp) as i64;
        let time_diff_ns = (frame_diff * 1_000_000_000) / self.sample_rate as i64;
        let master_playout = (self.anchor_network_time_ns as i64 + time_diff_ns) as u64;
        // local_time = master_time - offset
        master_playout.wrapping_sub(ptp_offset)
    }

    /// How many nanoseconds until this RTP frame should play?
    pub fn delay_until_playout(&self, rtp_timestamp: u32, ptp_offset: u64) -> i64 {
        let target = self.local_playout_time(rtp_timestamp, ptp_offset);
        let now = now_ns();
        target as i64 - now as i64
    }
}

#[cfg(test)]
mod anchor_tests {
    use super::*;

    #[test]
    fn anchor_playout_at_anchor_point() {
        let anchor = PtpAnchor::new(1, 1000, 5, 0, 44100);
        // At the anchor RTP time, playout should be at anchor_network_time - offset
        let local = anchor.local_playout_time(1000, 100);
        assert_eq!(local, 5_000_000_000 - 100);
    }

    #[test]
    fn anchor_playout_one_second_later() {
        let anchor = PtpAnchor::new(1, 0, 10, 0, 44100);
        // 44100 frames later = 1 second
        let local = anchor.local_playout_time(44100, 0);
        assert_eq!(local, 11_000_000_000); // 10s + 1s
    }

    #[test]
    fn anchor_playout_with_offset() {
        let anchor = PtpAnchor::new(1, 0, 10, 0, 48000);
        // 48000 frames = 1 second, offset = 500ms
        let local = anchor.local_playout_time(48000, 500_000_000);
        // master time = 11s, local = 11s - 0.5s = 10.5s
        assert_eq!(local, 10_500_000_000);
    }

    #[test]
    fn anchor_network_frac_conversion() {
        // frac = 0x8000000000000000 means 0.5 seconds
        let anchor = PtpAnchor::new(1, 0, 1, 0x8000_0000_0000_0000, 44100);
        assert_eq!(anchor.anchor_network_time_ns, 1_500_000_000);
    }
}
