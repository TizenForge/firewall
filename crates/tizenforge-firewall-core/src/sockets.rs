//! The sockets with a remote address on the network.
use crate::rules::REPAIR_PORTS;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// The inodes of the connected sockets that leave the TV. A UDP socket without `connect` has no remote address here.
pub fn remote(proc: &Path) -> Vec<u64> {
    ["tcp", "tcp6", "udp", "udp6"]
        .iter()
        .filter_map(|name| fs::read_to_string(proc.join("net").join(name)).ok())
        .flat_map(|table| table.lines().skip(1).filter_map(inode).collect::<Vec<_>>())
        .collect()
}

fn inode(line: &str) -> Option<u64> {
    let mut words = line.split_whitespace().skip(1);
    let port = u16::from_str_radix(words.next()?.split_once(':')?.1, 16).ok()?;
    let address = address(words.next()?.split_once(':')?.0)?;
    // A socket in TIME_WAIT has no owner and the inode 0.
    let inode = words.nth(6)?.parse().ok().filter(|&inode| inode != 0)?;
    (!REPAIR_PORTS.contains(&port) && !address.is_loopback() && !address.is_unspecified()).then_some(inode)
}

/// The kernel prints each group of 32 bits in the byte order of the processor. The TV and the PC are little-endian.
fn address(hex: &str) -> Option<IpAddr> {
    let mut bytes = Vec::with_capacity(16);
    for start in (0..hex.len()).step_by(8) {
        bytes.extend(u32::from_str_radix(hex.get(start..start + 8)?, 16).ok()?.to_le_bytes());
    }
    if let Ok(bytes) = <[u8; 4]>::try_from(bytes.as_slice()) {
        return Some(Ipv4Addr::from(bytes).into());
    }
    Some(Ipv6Addr::from(<[u8; 16]>::try_from(bytes.as_slice()).ok()?).to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_and_inodes() {
        assert_eq!(address("0A0200C0"), Some("192.0.2.10".parse().unwrap()));
        assert_eq!(address("0000000000000000FFFF00000100007F"), Some("127.0.0.1".parse().unwrap()));
        let line = |remote: &str, inode: u32| {
            format!("  0: 0A0200C0:C2E0 {remote}:01BB 08 00000000:00000001 00:00000000 00000000  5001        0 {inode} 1 x")
        };
        assert_eq!(inode(&line("1BD9A803", 77)), Some(77));
        assert_eq!(inode(&line("0100007F", 77)), None);
        assert_eq!(inode(&line("1BD9A803", 0)), None);
        assert_eq!(inode(&line("1BD9A803", 77).replace(":C2E0", ":0016")), None);
    }
}
