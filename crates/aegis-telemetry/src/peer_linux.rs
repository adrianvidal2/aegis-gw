use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};

use aegis_core::LocalPeerInfo;
use dashmap::DashMap;

static PASSWD_CACHE: OnceLock<RwLock<HashMap<u32, String>>> = OnceLock::new();
static PEER_CACHE: OnceLock<DashMap<(SocketAddr, SocketAddr), CachedPeer>> = OnceLock::new();

#[derive(Clone)]
struct CachedPeer {
    info: LocalPeerInfo,
    cached_at: Instant,
}

const PEER_CACHE_TTL: Duration = Duration::from_secs(30);

/// Fast non-blocking cache lookup for a previously resolved loopback TCP connection (keep-alive).
/// Executes in < 1 μs with zero syscalls.
pub fn lookup_cached_local_peer(peer: SocketAddr, local: SocketAddr) -> Option<LocalPeerInfo> {
    let cache = PEER_CACHE.get_or_init(DashMap::new);
    if let Some(entry) = cache.get(&(peer, local)) {
        if entry.cached_at.elapsed() <= PEER_CACHE_TTL {
            return Some(entry.info.clone());
        }
    }
    None
}

/// Resolves UID, system username, PID, and process name for a local loopback TCP connection
/// on Linux by reading `/proc/net/tcp` (or `tcp6`) and scanning `/proc/<pid>/fd`.
///
/// Results are cached in a lock-free `DashMap` keyed by `(peer, local)` so keep-alive connections
/// resolve in < 1 μs. Call this from `tokio::task::spawn_blocking` so it never blocks the hot path.
pub fn resolve_local_tcp_peer(peer: SocketAddr, local: SocketAddr) -> Option<LocalPeerInfo> {
    if !peer.ip().is_loopback() || !local.ip().is_loopback() {
        return None;
    }

    if let Some(cached) = lookup_cached_local_peer(peer, local) {
        return Some(cached);
    }

    #[cfg(target_os = "linux")]
    {
        let (uid, inode) = match (peer.ip(), local.ip()) {
            (IpAddr::V4(peer_v4), IpAddr::V4(local_v4)) => {
                find_tcp4_uid_inode(peer_v4, peer.port(), local_v4, local.port())?
            }
            (IpAddr::V6(peer_v6), IpAddr::V6(local_v6)) => {
                find_tcp6_uid_inode(peer_v6, peer.port(), local_v6, local.port())?
            }
            _ => return None,
        };

        let username = lookup_username(uid);
        let (pid, process_name) = if inode > 0 {
            find_pid_by_socket_inode(inode)
                .map(|(p, c)| (Some(p), Some(c)))
                .unwrap_or((None, None))
        } else {
            (None, None)
        };

        let info = LocalPeerInfo {
            uid,
            username,
            pid,
            process_name,
        };

        let cache = PEER_CACHE.get_or_init(DashMap::new);
        if cache.len() > 2048 {
            cache.retain(|_, v| v.cached_at.elapsed() <= PEER_CACHE_TTL);
        }
        cache.insert(
            (peer, local),
            CachedPeer {
                info: info.clone(),
                cached_at: Instant::now(),
            },
        );

        Some(info)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (peer, local);
        None
    }
}

#[cfg(target_os = "linux")]
fn encode_ipv4_proc(ip: Ipv4Addr, port: u16) -> String {
    let octets = ip.octets();
    let le = u32::from_le_bytes(octets);
    format!("{le:08X}:{port:04X}")
}

#[cfg(target_os = "linux")]
fn encode_ipv6_proc(ip: Ipv6Addr, port: u16) -> String {
    let bytes = ip.octets();
    let mut out = String::with_capacity(37);
    for chunk in bytes.chunks_exact(4) {
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        out.push_str(&format!("{word:08X}"));
    }
    out.push_str(&format!(":{port:04X}"));
    out
}

#[cfg(target_os = "linux")]
fn find_tcp4_uid_inode(
    peer_ip: Ipv4Addr,
    peer_port: u16,
    local_ip: Ipv4Addr,
    local_port: u16,
) -> Option<(u32, u64)> {
    let target_local = encode_ipv4_proc(peer_ip, peer_port);
    let target_rem = encode_ipv4_proc(local_ip, local_port);
    parse_proc_net_tcp("/proc/net/tcp", &target_local, &target_rem)
}

#[cfg(target_os = "linux")]
fn find_tcp6_uid_inode(
    peer_ip: Ipv6Addr,
    peer_port: u16,
    local_ip: Ipv6Addr,
    local_port: u16,
) -> Option<(u32, u64)> {
    let target_local = encode_ipv6_proc(peer_ip, peer_port);
    let target_rem = encode_ipv6_proc(local_ip, local_port);
    parse_proc_net_tcp("/proc/net/tcp6", &target_local, &target_rem)
}

#[cfg(target_os = "linux")]
fn parse_proc_net_tcp(path: &str, target_local: &str, target_rem: &str) -> Option<(u32, u64)> {
    let content = fs::read_to_string(path).ok()?;
    for line in content.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let _slot = fields.next()?;
        let local_addr = fields.next()?;
        let rem_addr = fields.next()?;
        if local_addr.eq_ignore_ascii_case(target_local)
            && rem_addr.eq_ignore_ascii_case(target_rem)
        {
            // Columns: 0:sl 1:local 2:rem 3:st 4:tx:rx 5:tr:tm 6:retrnsmt 7:uid 8:timeout 9:inode
            let uid_str = fields.nth(4)?;
            let _timeout = fields.next()?;
            let inode_str = fields.next()?;
            let uid = uid_str.parse::<u32>().ok()?;
            let inode = inode_str.parse::<u64>().ok()?;
            return Some((uid, inode));
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn find_pid_by_socket_inode(inode: u64) -> Option<(u32, String)> {
    let needle = format!("socket:[{inode}]");
    let entries = fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path())
                && target.to_string_lossy() == needle
            {
                let comm = fs::read_to_string(entry.path().join("comm"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_else(|_| "unknown".to_string());
                return Some((pid, comm));
            }
        }
    }
    None
}

fn load_passwd_map() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    if let Ok(content) = fs::read_to_string("/etc/passwd") {
        for line in content.lines() {
            let mut parts = line.split(':');
            let Some(user) = parts.next() else { continue };
            let _pw = parts.next();
            let Some(uid_str) = parts.next() else {
                continue;
            };
            if let Ok(uid) = uid_str.parse::<u32>() {
                map.insert(uid, user.to_string());
            }
        }
    }
    map
}

fn lookup_username(uid: u32) -> Option<String> {
    let cache = PASSWD_CACHE.get_or_init(|| RwLock::new(load_passwd_map()));
    if let Ok(guard) = cache.read()
        && let Some(user) = guard.get(&uid)
    {
        return Some(user.clone());
    }
    let fresh = load_passwd_map();
    let found = fresh.get(&uid).cloned();
    if let Ok(mut guard) = cache.write() {
        *guard = fresh;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    #[cfg(target_os = "linux")]
    fn encodes_ipv4_and_resolves_live_loopback_peer() {
        assert_eq!(encode_ipv4_proc(Ipv4Addr::LOCALHOST, 8090), "0100007F:1F9A");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let server_addr = listener.local_addr().unwrap();
        let _client = TcpStream::connect(server_addr).expect("connect loopback");
        let (_accepted, peer_addr) = listener.accept().expect("accept loopback");

        let info = resolve_local_tcp_peer(peer_addr, server_addr)
            .expect("should resolve local loopback peer on Linux");
        assert!(info.username.is_some());
        assert_eq!(info.pid, Some(std::process::id()));
        assert!(info.process_name.is_some());
    }
}
