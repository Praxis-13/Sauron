use crate::config::Config;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    io::{Read, Seek, SeekFrom},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::{Duration, Instant},
};

const PAIRING_WINDOW: Duration = Duration::from_secs(1);
const GITHUB_DNS_TTL: Duration = Duration::from_secs(60);
const MAX_LOG_CHUNK: u64 = 65_536;
const MAX_PARTIAL_LEN: usize = 65_536;

/// Official GitHub `git` SSH IPv4 ranges (`https://api.github.com/meta`).
/// Only used to skip outbound connections to remote port 22 when
/// `Config::allow_github_ssh` is enabled; inbound port 22 is always alerted.
const GITHUB_GIT_V4: &[([u8; 4], u8)] = &[
    ([192, 30, 252, 0], 22),
    ([185, 199, 108, 0], 22),
    ([140, 82, 112, 0], 20),
    ([143, 55, 64, 0], 20),
    ([20, 205, 243, 166], 32),
    ([20, 205, 243, 161], 32),
    ([20, 205, 243, 160], 32),
    ([20, 247, 166, 64], 28),
    ([20, 6, 7, 16], 28),
    ([57, 155, 223, 240], 28),
    ([20, 87, 245, 0], 32),
    ([20, 87, 245, 2], 32),
    ([20, 87, 245, 4], 32),
    ([4, 237, 22, 38], 32),
    ([4, 237, 22, 36], 32),
    ([4, 237, 22, 40], 32),
    ([4, 196, 32, 112], 28),
    ([4, 195, 217, 80], 28),
    ([4, 228, 31, 150], 32),
    ([4, 228, 31, 144], 32),
    ([4, 228, 31, 145], 32),
    ([20, 207, 73, 82], 32),
    ([20, 207, 73, 81], 32),
    ([20, 207, 73, 83], 32),
    ([4, 187, 247, 160], 28),
    ([4, 186, 157, 192], 28),
    ([135, 235, 149, 144], 28),
    ([20, 27, 177, 113], 32),
    ([20, 27, 177, 119], 32),
    ([20, 27, 177, 118], 32),
    ([20, 27, 163, 208], 28),
    ([20, 200, 245, 247], 32),
    ([20, 200, 245, 244], 32),
    ([20, 200, 245, 248], 32),
    ([20, 175, 192, 147], 32),
    ([20, 175, 192, 146], 32),
    ([20, 233, 83, 145], 32),
    ([20, 233, 83, 148], 32),
    ([20, 233, 83, 149], 32),
    ([20, 29, 134, 23], 32),
    ([20, 29, 134, 22], 32),
    ([20, 29, 134, 19], 32),
    ([4, 149, 173, 80], 28),
    ([172, 194, 155, 208], 28),
    ([48, 200, 82, 112], 28),
    ([48, 202, 10, 80], 28),
    ([172, 194, 218, 192], 28),
    ([172, 139, 64, 112], 28),
    ([48, 202, 91, 176], 28),
    ([57, 166, 80, 144], 28),
    ([20, 64, 190, 224], 28),
    ([20, 199, 39, 232], 32),
    ([20, 199, 39, 227], 32),
    ([20, 217, 135, 5], 32),
    ([20, 217, 135, 1], 32),
    ([20, 217, 135, 4], 32),
    ([4, 225, 11, 194], 32),
    ([4, 225, 11, 199], 32),
    ([4, 225, 11, 200], 32),
    ([172, 130, 201, 80], 28),
    ([4, 225, 187, 240], 28),
    ([172, 130, 153, 16], 28),
    ([172, 130, 45, 112], 28),
    ([4, 225, 189, 240], 28),
    ([172, 130, 18, 192], 28),
    ([172, 130, 99, 48], 28),
    ([20, 250, 119, 67], 32),
    ([20, 250, 119, 68], 32),
    ([74, 161, 79, 192], 28),
    ([4, 163, 8, 144], 28),
    ([20, 208, 89, 80], 28),
    ([4, 208, 26, 197], 32),
    ([4, 208, 26, 193], 32),
    ([4, 208, 26, 198], 32),
    ([4, 207, 215, 240], 28),
    ([4, 209, 112, 0], 28),
    ([4, 209, 111, 112], 28),
    ([74, 158, 248, 0], 28),
    ([20, 26, 156, 215], 32),
    ([20, 26, 156, 213], 32),
    ([20, 26, 156, 214], 32),
    ([20, 26, 58, 32], 28),
    ([20, 26, 68, 64], 28),
    ([4, 159, 108, 160], 28),
    ([4, 234, 31, 32], 28),
    ([4, 159, 197, 192], 28),
    ([4, 234, 31, 128], 28),
    ([4, 158, 254, 48], 28),
    ([4, 234, 47, 112], 28),
    ([20, 254, 76, 112], 28),
    ([172, 182, 252, 133], 32),
    ([172, 182, 252, 130], 32),
    ([172, 182, 252, 135], 32),
    ([4, 236, 95, 112], 28),
    ([20, 169, 109, 160], 28),
    ([20, 172, 24, 160], 28),
    ([4, 249, 131, 164], 32),
    ([4, 249, 131, 163], 32),
    ([48, 202, 248, 40], 32),
    ([48, 202, 248, 38], 32),
    ([40, 121, 125, 208], 28),
    ([40, 121, 125, 32], 28),
    ([40, 121, 125, 192], 28),
    ([40, 121, 125, 176], 28),
    ([40, 121, 125, 144], 28),
    ([40, 121, 125, 160], 28),
    ([40, 121, 125, 128], 28),
    ([48, 204, 201, 5], 32),
    ([48, 204, 201, 6], 32),
];

/// Official GitHub `git` SSH IPv6 ranges (`https://api.github.com/meta`).
const GITHUB_GIT_V6: &[([u16; 8], u8)] = &[
    ([0x2a0a, 0xa440, 0, 0, 0, 0, 0, 0], 29),
    ([0x2606, 0x50c0, 0, 0, 0, 0, 0, 0], 32),
];

fn in_v4_cidr(ip: Ipv4Addr, net: [u8; 4], prefix: u8) -> bool {
    let shift = 32u32.saturating_sub(u32::from(prefix));
    let mask = u32::MAX.checked_shl(shift).unwrap_or(0);
    (u32::from(ip) & mask) == (u32::from(Ipv4Addr::from(net)) & mask)
}

fn in_v6_cidr(ip: Ipv6Addr, net: [u16; 8], prefix: u8) -> bool {
    let shift = 128u32.saturating_sub(u32::from(prefix));
    let mask = u128::MAX.checked_shl(shift).unwrap_or(0);
    (u128::from(ip) & mask) == (u128::from(Ipv6Addr::from(net)) & mask)
}

/// True when `ip` belongs to GitHub's published `git` SSH IP ranges.
pub fn is_github_git_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => GITHUB_GIT_V4
            .iter()
            .any(|&(net, prefix)| in_v4_cidr(v4, net, prefix)),
        IpAddr::V6(v6) => GITHUB_GIT_V6
            .iter()
            .any(|&(net, prefix)| in_v6_cidr(v6, net, prefix)),
    }
}

/// True only for globally routable unicast addresses, so spoofed local DNS or
/// `/etc/hosts` entries can never exempt private/LAN/loopback SSH tunnels.
fn is_public_unicast(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_multicast()
                && !v4.is_unspecified()
                && a != 0
                && a < 240
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 192 && b == 0 && c == 0)
                && !(a == 198 && (b == 18 || b == 19))
        }
        IpAddr::V6(v6) => {
            let [s0, s1, ..] = v6.segments();
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && (s0 & 0xfe00) != 0xfc00
                && (s0 & 0xffc0) != 0xfe80
                && !(s0 == 0x2001 && s1 == 0x0db8)
        }
    }
}

fn resolve_github_ips() -> BTreeSet<IpAddr> {
    let mut found = BTreeSet::new();
    for host in ["github.com", "ssh.github.com"] {
        if let Ok(addrs) = (host, 22).to_socket_addrs() {
            for addr in addrs {
                let ip = normalize_ip(addr.ip());
                if is_public_unicast(ip) {
                    found.insert(ip);
                }
            }
        }
    }
    found
}

#[derive(Default)]
struct GitHubCache {
    ips: BTreeSet<IpAddr>,
    checked_at: Option<Instant>,
}

impl GitHubCache {
    fn matches(&mut self, ip: IpAddr, now: Instant, resolve_dns: bool) -> bool {
        let ip = normalize_ip(ip);
        if is_github_git_ip(ip) {
            return true;
        }
        if !resolve_dns || !is_public_unicast(ip) {
            return false;
        }
        self.matches_with(ip, now, resolve_github_ips)
    }

    fn matches_with(
        &mut self,
        ip: IpAddr,
        now: Instant,
        lookup: impl FnOnce() -> BTreeSet<IpAddr>,
    ) -> bool {
        let ip = normalize_ip(ip);
        if !is_public_unicast(ip) {
            return false;
        }
        let fresh = self
            .checked_at
            .is_some_and(|at| now.saturating_duration_since(at) < GITHUB_DNS_TTL);
        if !fresh {
            self.ips = lookup()
                .into_iter()
                .map(normalize_ip)
                .filter(|&addr| is_public_unicast(addr))
                .collect();
            self.checked_at = Some(now);
        }
        self.ips.contains(&ip)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Peer {
    pub protocol: &'static str,
    pub ip: IpAddr,
    pub remote: u16,
    pub local_ip: IpAddr,
    pub local: u16,
    /// True when this machine opened the connection (reverse VNC, remote-support tools).
    pub outbound: bool,
}

impl Peer {
    pub fn detail(&self) -> String {
        let remote = std::net::SocketAddr::new(self.ip, self.remote);
        if self.remote == 0 {
            format!("{}  {}  (x11vnc log)", self.protocol, self.ip)
        } else if self.outbound {
            format!("{} :{} -> {} (outgoing)", self.protocol, self.local, remote)
        } else {
            format!("{} {} -> :{}", self.protocol, remote, self.local)
        }
    }
}

/// The 42 network's own telemetry: routine connections from it to port 1337
/// (CRC) aren't reported; anyone else's are.
pub const CRC_TELEMETRY: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 23, 1, 31));

/// Remote-access ports, watched in both directions: a connection counts
/// whether this computer's end or the other end uses the port.
fn service(c: &Config, port: u16) -> Option<&'static str> {
    Some(match port {
        22 if c.watch_ssh => "SSH",
        5900..=5909 if c.watch_vnc => "VNC",
        3389 if c.watch_rdp => "RDP",
        4242 if c.watch_tools => "42-ftpkg",
        1337 if c.watch_tools => "42-CRC",
        7070 | 6568 if c.watch_tools => "AnyDesk",
        21115..=21119 if c.watch_tools => "RustDesk",
        _ => return None,
    })
}

/// Lines of the x11vnc log worth an alert: viewers connecting or leaving,
/// and wrong passwords.
pub fn vnc_event(line: &str) -> bool {
    line.contains("Got connection from client")
        || line.contains("authentication failed")
        || line.contains("viewer")
        || line
            .find("Client ")
            .is_some_and(|at| line[at..].contains("gone"))
}

/// Inbound services are matched on this machine's port.
fn inbound(c: &Config, local: u16) -> Option<&'static str> {
    if let Some(name) = service(c, local) {
        return Some(name);
    }
    Some(match local {
        5910..=5999 if c.watch_vnc => "VNC",
        11100 if c.watch_tools => "Veyon",
        4000 if c.watch_tools => "NoMachine",
        _ if c.custom_ports.contains_key(&local) => "Custom TCP",
        _ => return None,
    })
}

/// Tools that push the screen out from this machine are matched on the remote port.
fn outbound(c: &Config, remote: u16) -> Option<&'static str> {
    if let Some(name) = service(c, remote) {
        return Some(name);
    }
    Some(match remote {
        5500 if c.watch_vnc => "Reverse VNC",
        789 if c.watch_tools => "Epoptes",
        5938 if c.watch_tools => "TeamViewer",
        _ => return None,
    })
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
    }
}

fn unspecified_for(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    }
}

fn endpoint(s: &str) -> Option<(IpAddr, u16)> {
    let (ip, port) = s.split_once(':')?;
    if !(ip.len() == 8 || ip.len() == 32) || !ip.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if port.is_empty() || port.len() > 4 || !port.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut words = Vec::with_capacity(ip.len() / 2);
    for chunk in ip.as_bytes().as_chunks::<8>().0 {
        let hex = std::str::from_utf8(chunk).ok()?;
        let val = u32::from_str_radix(hex, 16).ok()?;
        words.extend_from_slice(&val.to_ne_bytes());
    }
    let addr = match words.len() {
        4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(words).ok()?)),
        16 => normalize_ip(IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(words).ok()?,
        ))),
        _ => return None,
    };
    let port_num = u16::from_str_radix(port, 16).ok()?;
    Some((addr, port_num))
}

fn parse_log_ip(line: &str) -> Option<IpAddr> {
    let (_, rest) = line.split_once("Got connection from client ")?;
    let token = rest.split_whitespace().next()?;
    let stripped = token
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(token);
    stripped.parse::<IpAddr>().ok().map(normalize_ip)
}

fn prune_expired(map: &mut BTreeMap<IpAddr, VecDeque<Instant>>, now: Instant) {
    for queue in map.values_mut() {
        while let Some(&ts) = queue.front() {
            if now.saturating_duration_since(ts) > PAIRING_WINDOW {
                queue.pop_front();
            } else {
                break;
            }
        }
    }
    map.retain(|_, queue| !queue.is_empty());
}

fn pop_valid(map: &mut BTreeMap<IpAddr, VecDeque<Instant>>, ip: IpAddr, now: Instant) -> bool {
    let Some(queue) = map.get_mut(&ip) else {
        return false;
    };
    while let Some(&ts) = queue.front() {
        queue.pop_front();
        if now.saturating_duration_since(ts) <= PAIRING_WINDOW {
            if queue.is_empty() {
                map.remove(&ip);
            }
            return true;
        }
    }
    map.remove(&ip);
    false
}

#[derive(Default)]
pub struct Watch {
    seen: BTreeSet<Peer>,
    tables: [BTreeSet<Peer>; 2],
    pub unavailable: [bool; 2],
    github: GitHubCache,
    unpaired_sockets: BTreeMap<IpAddr, VecDeque<Instant>>,
    unpaired_logs: BTreeMap<IpAddr, VecDeque<Instant>>,
    log: Option<(u64, u64, u64)>,
    started: bool,
    partial: String,
    /// Connections seen before and gone since the last poll.
    pub closed: Vec<Peer>,
    /// New x11vnc log lines about viewers and passwords since the last poll.
    pub vnc_events: Vec<String>,
}

impl Watch {
    pub fn poll(&mut self, c: &Config) -> Vec<Peer> {
        self.poll_inner(
            c,
            Path::new("/proc/net/tcp"),
            Path::new("/proc/net/tcp6"),
            &c.vnc_log,
            Instant::now(),
            true,
        )
    }

    pub fn poll_paths(
        &mut self,
        c: &Config,
        tcp: &Path,
        tcp6: &Path,
        log: &Path,
        now: Instant,
    ) -> Vec<Peer> {
        self.poll_inner(c, tcp, tcp6, log, now, false)
    }

    fn poll_inner(
        &mut self,
        c: &Config,
        tcp: &Path,
        tcp6: &Path,
        log: &Path,
        now: Instant,
        resolve_dns: bool,
    ) -> Vec<Peer> {
        let mut current_sockets = BTreeSet::new();
        for (index, path) in [tcp, tcp6].into_iter().enumerate() {
            let table = &mut self.tables[index];
            if let Ok(data) = fs::read_to_string(path) {
                self.unavailable[index] = false;
                table.clear();
                for line in data.lines().skip(1) {
                    let mut f = line.split_whitespace().skip(1);
                    // Every state but listening (0A): a connection that has
                    // just ended (TIME_WAIT) still shows who it was with.
                    let (Some((local_ip, local)), Some((ip, remote)), Some(state)) = (
                        f.next().and_then(endpoint),
                        f.next().and_then(endpoint),
                        f.next(),
                    ) else {
                        continue;
                    };
                    if state == "0A" || ip.is_unspecified() {
                        continue;
                    }
                    let (protocol, outbound) = match (inbound(c, local), outbound(c, remote)) {
                        (Some(name), _) => (name, false),
                        (None, Some(name)) => (name, true),
                        (None, None) => continue,
                    };
                    if protocol == "42-CRC" && ip == CRC_TELEMETRY {
                        continue;
                    }
                    if c.allow_github_ssh
                        && protocol == "SSH"
                        && outbound
                        && self.github.matches(ip, now, resolve_dns)
                    {
                        continue;
                    }
                    table.insert(Peer {
                        protocol,
                        ip,
                        remote,
                        local_ip,
                        local,
                        outbound,
                    });
                }
            } else {
                self.unavailable[index] = true;
            }
            current_sockets.extend(table.iter().cloned());
        }

        let new_sockets: Vec<Peer> = current_sockets.difference(&self.seen).cloned().collect();
        self.closed = self.seen.difference(&current_sockets).cloned().collect();
        self.vnc_events.clear();
        let mut log_ips = Vec::new();

        // Never block on a pipe or device given as the log: a plain file only.
        let opened = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(log)
            .and_then(|file| {
                if file.metadata()?.is_file() {
                    Ok(file)
                } else {
                    Err(std::io::Error::other("not a regular file"))
                }
            });
        match opened {
            Ok(mut file) => {
                if let Ok(meta) = file.metadata() {
                    let offset = match self.log {
                        Some((dev, ino, pos))
                            if dev == meta.dev() && ino == meta.ino() && pos <= meta.len() =>
                        {
                            pos
                        }
                        _ if !self.started => meta.len(),
                        _ => {
                            self.partial.clear();
                            0
                        }
                    };
                    if file.seek(SeekFrom::Start(offset)).is_ok() {
                        let mut data = Vec::new();
                        if let Ok(n) = file.take(MAX_LOG_CHUNK).read_to_end(&mut data) {
                            self.log = Some((meta.dev(), meta.ino(), offset + n as u64));
                            self.partial.push_str(&String::from_utf8_lossy(&data));
                            while let Some(end) = self.partial.find('\n') {
                                let line: String = self.partial.drain(..=end).collect();
                                if !c.watch_vnc {
                                    continue;
                                }
                                if vnc_event(&line) {
                                    let text: String = line
                                        .trim_end()
                                        .chars()
                                        .filter(|c| !c.is_control())
                                        .collect();
                                    self.vnc_events.push(text);
                                }
                                if let Some(ip) = parse_log_ip(&line) {
                                    log_ips.push(ip);
                                }
                            }
                            if self.partial.len() > MAX_PARTIAL_LEN {
                                self.partial.clear();
                            }
                        }
                    }
                }
            }
            Err(_) => {
                self.log = None;
                self.partial.clear();
            }
        }

        prune_expired(&mut self.unpaired_sockets, now);
        prune_expired(&mut self.unpaired_logs, now);

        let mut events = Vec::new();
        for peer in new_sockets {
            if peer.protocol == "VNC" {
                if pop_valid(&mut self.unpaired_logs, peer.ip, now) {
                    continue;
                }
                self.unpaired_sockets
                    .entry(peer.ip)
                    .or_default()
                    .push_back(now);
            }
            events.push(peer);
        }

        for ip in log_ips {
            if pop_valid(&mut self.unpaired_sockets, ip, now) {
                continue;
            }
            let peer = Peer {
                protocol: "VNC",
                ip,
                remote: 0,
                local_ip: unspecified_for(ip),
                local: 5900,
                outbound: false,
            };
            self.unpaired_logs.entry(ip).or_default().push_back(now);
            events.push(peer);
        }

        self.started = true;
        self.seen = current_sockets;
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static UNIT_SEQ: AtomicU64 = AtomicU64::new(0);

    struct UnitTempDir {
        path: std::path::PathBuf,
    }

    impl UnitTempDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let seq = UNIT_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "sg_net_unit_{label}_{}_{nanos}_{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for UnitTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn unit_endpoint_decodes_ipv4_ipv6_and_high_ports() {
        assert_eq!(
            endpoint("0100007F:1712"),
            Some((IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 5906))
        );
        assert_eq!(
            endpoint("2A0200C0:D903"),
            Some((IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)), 55555))
        );
        assert_eq!(
            endpoint("0100007F:FFFF"),
            Some((IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 65535))
        );
        assert_eq!(
            endpoint("00000000000000000000000001000000:170E"),
            Some((IpAddr::V6(Ipv6Addr::LOCALHOST), 5902))
        );
        // ::ffff:127.0.0.1 normalizes to 127.0.0.1
        assert_eq!(
            endpoint("0000000000000000FFFF00000100007F:170F"),
            Some((IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 5903))
        );
    }

    #[test]
    fn unit_endpoint_rejects_malformed_hex_lengths_and_signs() {
        for bad in [
            "",
            ":170C",
            "0100007:170C",
            "0100007F0:170C",
            "0000000000000000000000000100000:170C",
            "000000000000000000000000010000000:170C",
            "+100007F:170C",
            "0100007F:+70C",
            "0100007F:",
            "0100007F:10000",
            "ZZZZZZZZ:170C",
            "0100007F:ZZZZ",
        ] {
            assert_eq!(endpoint(bad), None, "expected None for {bad:?}");
        }
    }

    #[test]
    fn unit_classifies_inbound_listeners_and_outbound_screen_senders() {
        let c = Config::default();
        assert_eq!(inbound(&c, 5901), Some("VNC"));
        assert_eq!(inbound(&c, 11100), Some("Veyon"));
        assert_eq!(inbound(&c, 4000), Some("NoMachine"));
        // Watched in both directions, as the shell monitor does.
        for port in [22, 3389, 4242, 1337, 6568, 7070, 21117, 5900] {
            assert!(inbound(&c, port).is_some(), "{port} in");
            assert!(outbound(&c, port).is_some(), "{port} out");
        }
        assert_eq!(inbound(&c, 22), Some("SSH"));
        assert_eq!(inbound(&c, 4242), Some("42-ftpkg"));
        assert_eq!(inbound(&c, 1337), Some("42-CRC"));
        assert_eq!(outbound(&c, 6568), Some("AnyDesk"));
        assert_eq!(outbound(&c, 5500), Some("Reverse VNC"));
        assert_eq!(outbound(&c, 789), Some("Epoptes"));
        assert_eq!(outbound(&c, 5938), Some("TeamViewer"));
        assert_eq!(inbound(&c, 443), None);
        let off = Config {
            watch_tools: false,
            watch_vnc: false,
            ..Config::default()
        };
        assert_eq!(inbound(&off, 11100), None);
        assert_eq!(outbound(&off, 789), None);
        assert_eq!(outbound(&off, 5500), None);
    }

    #[test]
    fn unit_peer_detail_shows_direction() {
        let peer = Peer {
            protocol: "Epoptes",
            ip: [192, 0, 2, 9].into(),
            remote: 789,
            local_ip: [10, 0, 0, 5].into(),
            local: 40000,
            outbound: true,
        };
        assert_eq!(peer.detail(), "Epoptes :40000 -> 192.0.2.9:789 (outgoing)");
        let inbound_peer = Peer {
            protocol: "VNC",
            remote: 51000,
            local: 5900,
            outbound: false,
            ..peer
        };
        assert_eq!(inbound_peer.detail(), "VNC 192.0.2.9:51000 -> :5900");
    }

    #[test]
    fn unit_reports_like_the_shell_monitor() {
        let tmp = UnitTempDir::new("rci");
        let (tcp, tcp6, log) = (
            tmp.path.join("tcp"),
            tmp.path.join("tcp6"),
            tmp.path.join("log"),
        );
        let header = "sl  local_address rem_address   st\n";
        // 10.0.0.5 is this computer.
        let rows = [
            "0: 0500000A:0016 0301170A:C738 06", // SSH from 10.23.1.3, just ended (TIME_WAIT)
            "1: 0500000A:0539 1F01170A:D000 01", // 1337 from 10.23.1.31: routine telemetry
            "2: 0500000A:0539 0901170A:D001 01", // 1337 from 10.23.1.9: reported
            "3: 0500000A:D002 0A0A0A0A:1092 01", // out to 10.10.10.10:4242
            "4: 00000000:0016 00000000:0000 0A", // listening: not a connection
        ];
        fs::write(&tcp, format!("{header}{}\n", rows.join("\n"))).unwrap();
        fs::write(&tcp6, header).unwrap();
        fs::write(&log, "old line before BeauCold started: viewer\n").unwrap();
        let cfg = Config::default();
        let mut watch = Watch::default();
        let t0 = Instant::now();
        let found = watch.poll_paths(&cfg, &tcp, &tcp6, &log, t0);
        let mut seen: Vec<(&str, IpAddr, bool)> = found
            .iter()
            .map(|p| (p.protocol, p.ip, p.outbound))
            .collect();
        seen.sort();
        assert_eq!(
            seen,
            [
                ("42-CRC", IpAddr::V4(Ipv4Addr::new(10, 23, 1, 9)), false),
                ("42-ftpkg", IpAddr::V4(Ipv4Addr::new(10, 10, 10, 10)), true),
                ("SSH", IpAddr::V4(Ipv4Addr::new(10, 23, 1, 3)), false),
            ]
        );
        assert!(watch.vnc_events.is_empty(), "history isn't reported");
        // The connections end; x11vnc writes about a viewer.
        fs::write(&tcp, header).unwrap();
        fs::write(
            &log,
            "old line before BeauCold started: viewer\n\
             22/11 authentication failed for 10.23.1.3\n\
             22/11 Client 10.23.1.3 gone\n\
             22/11 unrelated line\n",
        )
        .unwrap();
        assert!(watch
            .poll_paths(&cfg, &tcp, &tcp6, &log, t0 + Duration::from_secs(1))
            .is_empty());
        assert_eq!(watch.closed.len(), 3);
        assert_eq!(watch.vnc_events.len(), 2);
        assert!(watch.vnc_events[0].contains("authentication failed"));
    }

    #[test]
    fn unit_not_found_resets_log_state_and_partial_buffer() {
        let tmp = UnitTempDir::new("notfound_reset");
        let tcp = tmp.path.join("tcp");
        let tcp6 = tmp.path.join("tcp6");
        let log = tmp.path.join("x11vnc.log");
        fs::write(&tcp, "sl  local_address rem_address   st\n").unwrap();
        fs::write(&tcp6, "sl  local_address rem_address   st\n").unwrap();
        fs::write(&log, "").unwrap();

        let cfg = Config::default();
        let mut watch = Watch::default();
        let t0 = Instant::now();
        assert!(watch.poll_paths(&cfg, &tcp, &tcp6, &log, t0).is_empty());
        assert!(watch.log.is_some());

        // Write partial line without newline
        fs::write(&log, "Got connection from client ").unwrap();
        assert!(watch
            .poll_paths(&cfg, &tcp, &tcp6, &log, t0 + Duration::from_millis(100))
            .is_empty());
        assert_eq!(watch.partial, "Got connection from client ");

        // Remove log file -> NotFound must clear self.log and self.partial
        fs::remove_file(&log).unwrap();
        assert!(watch
            .poll_paths(&cfg, &tcp, &tcp6, &log, t0 + Duration::from_millis(200))
            .is_empty());
        assert!(watch.log.is_none());
        assert!(watch.partial.is_empty());

        // Recreate log file -> partial buffer must not bleed into new line
        fs::write(&log, "192.0.2.55\n").unwrap();
        assert!(watch
            .poll_paths(&cfg, &tcp, &tcp6, &log, t0 + Duration::from_millis(300))
            .is_empty());
    }

    #[test]
    fn unit_github_ssh_skips_only_outbound_github_when_allowed() {
        let tmp = UnitTempDir::new("github_ssh");
        let (tcp, tcp6, log) = (
            tmp.path.join("tcp"),
            tmp.path.join("tcp6"),
            tmp.path.join("log"),
        );
        let header = "sl  local_address rem_address   st\n";
        // 10.0.0.5 (0500000A) is this machine.
        // 140.82.121.4 (0479528C) is github.com (in 140.82.112.0/20).
        // 20.205.243.166 (A6F3CD14) is regional GitHub git edge (/32).
        // 1.1.1.1 (01010101) is a non-GitHub public host.
        let rows_v4 = [
            "0: 0500000A:C001 0479528C:0016 01", // outbound SSH to github.com (ESTABLISHED)
            "1: 0500000A:C002 A6F3CD14:0016 06", // outbound SSH to regional GitHub (TIME_WAIT)
            "2: 0500000A:0016 0479528C:D123 01", // INBOUND SSH from GitHub IP: must still alert
            "3: 0500000A:C003 01010101:0016 01", // outbound SSH to non-GitHub IP: must alert
        ];
        // 2606:50c0:8000::1 is GitHub IPv6 (2606:50c0::/32).
        let gh_v6 = "C0500626000000800000000001000000";
        let local_v6 = "00000000000000000000000001000000";
        let rows_v6 = [format!("0: {local_v6}:C004 {gh_v6}:0016 01")];
        fs::write(&tcp, format!("{header}{}\n", rows_v4.join("\n"))).unwrap();
        fs::write(&tcp6, format!("{header}{}\n", rows_v6.join("\n"))).unwrap();
        fs::write(&log, "").unwrap();

        let t0 = Instant::now();
        let mut allowed = Watch::default();
        let cfg_allow = Config::default();
        assert!(cfg_allow.allow_github_ssh);
        let found = allowed.poll_paths(&cfg_allow, &tcp, &tcp6, &log, t0);
        let mut summary: Vec<(IpAddr, bool)> = found.iter().map(|p| (p.ip, p.outbound)).collect();
        summary.sort();
        assert_eq!(
            summary,
            [
                (IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), true),
                (IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4)), false),
            ]
        );

        // When disabled, every GitHub outbound SSH connection alerts too.
        let mut strict = Watch::default();
        let cfg_warn = Config {
            allow_github_ssh: false,
            ..Config::default()
        };
        let all = strict.poll_paths(&cfg_warn, &tcp, &tcp6, &log, t0);
        assert_eq!(all.len(), 5);
    }

    #[test]
    fn unit_github_dns_cache_rejects_private_ips_and_respects_ttl() {
        let mut cache = GitHubCache::default();
        let t0 = Instant::now();
        let dynamic_pub: IpAddr = Ipv4Addr::new(93, 184, 216, 34).into();
        let lan_ip: IpAddr = Ipv4Addr::new(10, 23, 1, 5).into();
        let mut calls = 0usize;

        // Spoofed LAN IP returned by resolver is never accepted.
        assert!(!cache.matches_with(lan_ip, t0, || {
            calls += 1;
            BTreeSet::from([lan_ip, dynamic_pub])
        }));
        assert_eq!(calls, 0);

        // Public IP returned by resolver is cached until TTL expires.
        assert!(cache.matches_with(dynamic_pub, t0, || {
            calls += 1;
            BTreeSet::from([lan_ip, dynamic_pub])
        }));
        assert_eq!(calls, 1);
        assert!(!cache.ips.contains(&lan_ip));
        assert!(
            cache.matches_with(dynamic_pub, t0 + Duration::from_secs(30), || {
                calls += 1;
                BTreeSet::new()
            })
        );
        assert_eq!(calls, 1);

        // After TTL, cache refreshes.
        assert!(
            !cache.matches_with(dynamic_pub, t0 + Duration::from_secs(61), || {
                calls += 1;
                BTreeSet::new()
            })
        );
        assert_eq!(calls, 2);
        assert!(is_github_git_ip(Ipv4Addr::new(140, 82, 121, 4).into()));
        assert!(is_github_git_ip(
            Ipv6Addr::new(0x2a0a, 0xa440, 0, 1, 0, 0, 0, 1).into()
        ));
        assert!(!is_github_git_ip(lan_ip));
    }
}
