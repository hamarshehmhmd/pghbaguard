//! IPv4 and IPv6 network math for `pg_hba.conf` addresses.
//!
//! PostgreSQL accepts either `address/prefix` or `address netmask`. The mask
//! must be contiguous, and the address must not have host bits set. A later
//! network is subsumed by an earlier one when every address in the later
//! network is inside the earlier network.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A network address with host bits already cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

/// Why a CIDR token was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CidrError {
    InvalidIp,
    InvalidPrefix,
    HostBitsSet,
}

/// Why an `address netmask` pair was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskError {
    InvalidMask,
    FamilyMismatch,
    NonContiguous,
    HostBitsSet,
}

impl Cidr {
    pub fn parse(token: &str) -> Result<Self, CidrError> {
        let (addr_text, prefix_text) = token.rsplit_once('/').ok_or(CidrError::InvalidPrefix)?;
        if addr_text.is_empty() {
            return Err(CidrError::InvalidIp);
        }
        if prefix_text.is_empty() {
            return Err(CidrError::InvalidPrefix);
        }
        let addr: IpAddr = addr_text.parse().map_err(|_| CidrError::InvalidIp)?;
        let prefix: u8 = prefix_text.parse().map_err(|_| CidrError::InvalidPrefix)?;
        Self::from_parts(addr, prefix).map_err(|error| match error {
            MaskError::HostBitsSet => CidrError::HostBitsSet,
            _ => CidrError::InvalidPrefix,
        })
    }

    pub fn from_ip_and_mask(addr: IpAddr, mask_text: &str) -> Result<Self, MaskError> {
        let mask: IpAddr = mask_text.parse().map_err(|_| MaskError::InvalidMask)?;
        if !same_family(addr, mask) {
            return Err(MaskError::FamilyMismatch);
        }
        let prefix = prefix_from_mask(mask)?;
        Self::from_parts(addr, prefix)
    }

    pub fn from_parts(addr: IpAddr, prefix: u8) -> Result<Self, MaskError> {
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max {
            return Err(MaskError::InvalidMask);
        }
        if host_bits_set(addr, prefix) {
            return Err(MaskError::HostBitsSet);
        }
        Ok(Cidr {
            addr: mask_ip(addr, prefix),
            prefix,
        })
    }

    pub fn contains_ip(self, ip: IpAddr) -> bool {
        same_family(self.addr, ip) && mask_ip(ip, self.prefix) == self.addr
    }

    pub fn contains_cidr(self, other: Cidr) -> bool {
        other.prefix >= self.prefix && self.contains_ip(other.addr)
    }

    /// The network is entirely inside `127.0.0.0/8` or is exactly `::1/128`.
    pub fn is_loopback_only(self) -> bool {
        match self.addr {
            IpAddr::V4(addr) => self.prefix >= 8 && addr.octets()[0] == 127,
            IpAddr::V6(addr) => self.prefix == 128 && addr.is_loopback(),
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

fn same_family(left: IpAddr, right: IpAddr) -> bool {
    matches!(
        (left, right),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    )
}

/// Convert a netmask into a prefix length.
///
/// The mask must be a run of one-bits followed by a run of zero-bits.
pub fn prefix_from_mask(mask: IpAddr) -> Result<u8, MaskError> {
    let bytes: Vec<u8> = match mask {
        IpAddr::V4(addr) => addr.octets().to_vec(),
        IpAddr::V6(addr) => addr.octets().to_vec(),
    };
    let mut prefix = 0u8;
    let mut seen_zero = false;
    for byte in bytes {
        for shift in (0..8).rev() {
            let bit = (byte >> shift) & 1;
            if bit == 1 {
                if seen_zero {
                    return Err(MaskError::NonContiguous);
                }
                prefix += 1;
            } else {
                seen_zero = true;
            }
        }
    }
    Ok(prefix)
}

fn host_bits_set(addr: IpAddr, prefix: u8) -> bool {
    mask_ip(addr, prefix) != addr
}

fn mask_ip(addr: IpAddr, prefix: u8) -> IpAddr {
    match addr {
        IpAddr::V4(addr) => {
            let mut octets = addr.octets();
            mask_bytes(&mut octets, prefix);
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        IpAddr::V6(addr) => {
            let mut octets = addr.octets();
            mask_bytes(&mut octets, prefix);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
    }
}

fn mask_bytes(bytes: &mut [u8], prefix: u8) {
    let prefix = usize::from(prefix);
    for (index, byte) in bytes.iter_mut().enumerate() {
        let start = index * 8;
        if start >= prefix {
            *byte = 0;
        } else if start + 8 > prefix {
            let keep = prefix - start;
            let mask = 0xffu8 << (8 - keep);
            *byte &= mask;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_v4_and_v6_cidr() {
        let v4 = Cidr::parse("10.1.0.0/16").unwrap();
        assert_eq!(v4.prefix, 16);
        assert!(v4.contains_ip("10.1.2.3".parse().unwrap()));
        assert!(!v4.contains_ip("10.2.0.1".parse().unwrap()));

        let v6 = Cidr::parse("2001:db8::/32").unwrap();
        assert!(v6.contains_ip("2001:db8:1::1".parse().unwrap()));
        assert!(!v6.contains_ip("2001:db9::1".parse().unwrap()));
        assert!(!v4.contains_ip("::1".parse().unwrap()));
    }

    #[test]
    fn rejects_host_bits_bad_prefix_and_bad_ip() {
        assert_eq!(Cidr::parse("10.1.2.15/24"), Err(CidrError::HostBitsSet));
        assert_eq!(Cidr::parse("10.0.0.0/33"), Err(CidrError::InvalidPrefix));
        assert_eq!(Cidr::parse("10.0.0.0/"), Err(CidrError::InvalidPrefix));
        assert_eq!(Cidr::parse("example/24"), Err(CidrError::InvalidIp));
        assert_eq!(Cidr::parse("/32"), Err(CidrError::InvalidIp));
        assert!(Cidr::parse("::1/128").is_ok());
        assert_eq!(Cidr::parse("::1/129"), Err(CidrError::InvalidPrefix));
    }

    #[test]
    fn netmask_contiguous_and_host_bits() {
        let cidr = Cidr::from_ip_and_mask("192.168.1.0".parse().unwrap(), "255.255.255.0").unwrap();
        assert_eq!(cidr.to_string(), "192.168.1.0/24");
        assert_eq!(
            Cidr::from_ip_and_mask("192.168.1.1".parse().unwrap(), "255.255.255.0"),
            Err(MaskError::HostBitsSet)
        );
        assert_eq!(
            prefix_from_mask("255.0.255.0".parse().unwrap()),
            Err(MaskError::NonContiguous)
        );
        assert_eq!(prefix_from_mask("0.0.0.0".parse().unwrap()).unwrap(), 0);
        assert_eq!(
            prefix_from_mask("255.255.255.255".parse().unwrap()).unwrap(),
            32
        );
        assert_eq!(
            prefix_from_mask("ffff:ffff::".parse().unwrap()).unwrap(),
            32
        );
        assert_eq!(
            Cidr::from_ip_and_mask("10.0.0.0".parse().unwrap(), "ffff::"),
            Err(MaskError::FamilyMismatch)
        );
        assert_eq!(
            Cidr::from_ip_and_mask("10.0.0.0".parse().unwrap(), "not-a-mask"),
            Err(MaskError::InvalidMask)
        );
    }

    #[test]
    fn supernet_contains_subnet() {
        let outer = Cidr::parse("10.0.0.0/8").unwrap();
        let inner = Cidr::parse("10.1.0.0/16").unwrap();
        let any = Cidr::parse("0.0.0.0/0").unwrap();
        let v6_any = Cidr::parse("::/0").unwrap();
        assert!(outer.contains_cidr(inner));
        assert!(!inner.contains_cidr(outer));
        assert!(any.contains_cidr(outer));
        assert!(!outer.contains_cidr(v6_any));
        assert!(v6_any.contains_ip("::1".parse().unwrap()));
    }

    #[test]
    fn loopback_ranges() {
        assert!(Cidr::parse("127.0.0.1/32").unwrap().is_loopback_only());
        assert!(Cidr::parse("127.0.0.0/8").unwrap().is_loopback_only());
        assert!(Cidr::parse("127.1.0.0/16").unwrap().is_loopback_only());
        assert!(!Cidr::parse("112.0.0.0/4").unwrap().is_loopback_only());
        assert!(!Cidr::parse("10.0.0.0/8").unwrap().is_loopback_only());
        assert!(Cidr::parse("::1/128").unwrap().is_loopback_only());
        assert!(!Cidr::parse("::/127").unwrap().is_loopback_only());
        assert!(!Cidr::parse("::/0").unwrap().is_loopback_only());
    }
}
