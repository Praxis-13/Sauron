use crate::config::Config;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    io::{Read, Seek, SeekFrom},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::MetadataExt,
    path::Path,
    time::{Duration, Instant},
};

const PAIRING_WINDOW: Duration = Duration::from_secs(1);
const MAX_LOG_CHUNK: u64 = 65_536;
const MAX_PARTIAL_LEN: usize = 65_536;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Peer {
    pub protocol: &'static str,
    pub ip: IpAddr,
    pub remote: u16,
    pub local_ip: IpAddr,
    pub local: u16,
}

impl Peer {
    pub fn detail(&self) -> String {
        if self.remote == 0 {
            format!("{}  {}  (x11vnc log)", self.protocol, self.ip)
        } else {
            format!(
                "{} {} -> :{}",
                self.protocol,
                std::net::SocketAddr::new(self.ip, self.remote),
                self.local
            )
        }
    }

    pub fn allow_key(&self) -> String {
        format!(
            "{}:{}/[{}]:{}",
            self.local_ip, self.local, self.ip, self.remote
        )
    }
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
    for chunk in ip.as_bytes().chunks_exact(8) {
        let hex = std::str::from_utf8(chunk).ok()?;
        let val = u32::from_str_radix(hex, 16).ok()?;
        words.extend_from_slice(&val.to_ne_bytes());
    }
    let addr = match words.len() {
        4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(words).ok()?)),
        16 => normalize_ip(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(words).ok()?))),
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
    allowed: BTreeSet<Peer>,
    unpaired_sockets: BTreeMap<IpAddr, VecDeque<Instant>>,
    unpaired_logs: BTreeMap<IpAddr, VecDeque<Instant>>,
    log: Option<(u64, u64, u64)>,
    started: bool,
    partial: String,
}

impl Watch {
    pub fn allow(&mut self, peer: Peer) {
        self.allowed.insert(peer);
    }

    pub fn revoke(&mut self, peer: &Peer) -> bool {
        self.allowed.remove(peer)
    }

    pub fn allowed(&self) -> &BTreeSet<Peer> {
        &self.allowed
    }

    pub fn is_allowed(&self, peer: &Peer) -> bool {
        self.allowed.contains(peer)
            || self
                .allowed
                .iter()
                .any(|a| a.remote == 0 && a.protocol == peer.protocol && a.ip == peer.ip)
    }

    pub fn poll(&mut self, c: &Config) -> Vec<Peer> {
        self.poll_paths(
            c,
            Path::new("/proc/net/tcp"),
            Path::new("/proc/net/tcp6"),
            Path::new("/var/log/x11vnc.log"),
            Instant::now(),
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
        let mut current_sockets = BTreeSet::new();
        for (index, path) in [tcp, tcp6].into_iter().enumerate() {
            let table = &mut self.tables[index];
            if let Ok(data) = fs::read_to_string(path) {
                self.unavailable[index] = false;
                table.clear();
                for line in data.lines().skip(1) {
                    let mut f = line.split_whitespace().skip(1);
                    let (Some((local_ip, local)), Some((ip, remote)), Some("01")) = (
                        f.next().and_then(endpoint),
                        f.next().and_then(endpoint),
                        f.next(),
                    ) else {
                        continue;
                    };
                    let protocol = match local {
                        5900..=5999 if c.watch_vnc => "VNC",
                        22 if c.watch_ssh => "SSH",
                        3389 if c.watch_rdp => "RDP",
                        _ if c.custom_ports.contains_key(&local) => "Custom TCP",
                        _ => continue,
                    };
                    table.insert(Peer {
                        protocol,
                        ip,
                        remote,
                        local_ip,
                        local,
                    });
                }
            } else {
                self.unavailable[index] = true;
            }
            current_sockets.extend(table.iter().cloned());
        }

        let new_sockets: Vec<Peer> = current_sockets.difference(&self.seen).cloned().collect();
        let mut log_ips = Vec::new();

        match fs::File::open(log) {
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
            if !self.is_allowed(&peer) {
                events.push(peer);
            }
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
            };
            self.unpaired_logs.entry(ip).or_default().push_back(now);
            if !self.is_allowed(&peer) {
                events.push(peer);
            }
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
    fn unit_peer_allow_key_formats_v4_and_v6() {
        let v4 = Peer {
            protocol: "VNC",
            ip: [127, 0, 0, 1].into(),
            remote: 45906,
            local_ip: [127, 0, 0, 1].into(),
            local: 5906,
        };
        assert_eq!(v4.allow_key(), "127.0.0.1:5906/[127.0.0.1]:45906");

        let v6 = Peer {
            protocol: "VNC",
            ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
            remote: 45906,
            local_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
            local: 5906,
        };
        assert_eq!(v6.allow_key(), "::1:5906/[::1]:45906");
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
}
