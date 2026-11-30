//! Network-prefix helper for per-network caps and rate limits.

use std::net::IpAddr;

/// The network an address belongs to: IPv4 /24 or IPv6 /64 (IPv4-mapped IPv6 counts as IPv4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Prefix {
    V4([u8; 3]),
    V6([u8; 8]),
}

pub fn prefix(ip: IpAddr) -> Prefix {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            Prefix::V4([o[0], o[1], o[2]])
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => prefix(IpAddr::V4(v4)),
            None => {
                let o = v6.octets();
                Prefix::V6(o[..8].try_into().expect("8 bytes"))
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn prefix_v4_24() {
        assert_eq!(prefix(ip("203.0.113.7")), prefix(ip("203.0.113.250")));
        assert_ne!(prefix(ip("203.0.113.7")), prefix(ip("203.0.114.7")));
        assert_eq!(prefix(ip("203.0.113.7")), Prefix::V4([203, 0, 113]));
    }

    #[test]
    fn prefix_v6_64() {
        assert_eq!(
            prefix(ip("2001:db8:1:2::1")),
            prefix(ip("2001:db8:1:2:ffff::9"))
        );
        assert_ne!(prefix(ip("2001:db8:1:2::1")), prefix(ip("2001:db8:1:3::1")));
    }

    #[test]
    fn prefix_mapped_v4() {
        assert_eq!(prefix(ip("::ffff:203.0.113.7")), prefix(ip("203.0.113.9")));
    }
}
