use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// IPv4 networks that ask. Besides the private classes of spec 5.5 this lists every other special-purpose block
/// (documentation, benchmarking, multicast, reserved, broadcast): an address that is not plainly public asks.
const PRIVATE_V4: [(Ipv4Addr, u8); 15] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16), // link-local, includes the metadata address 169.254.169.254
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4), // reserved, includes 255.255.255.255
];

const PRIVATE_V6: [(Ipv6Addr, u8); 8] = [
    (Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0), 48),
    (Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0), 64),
    // IETF protocol assignments: Teredo (which hides the IPv4 address it reaches), benchmarking, ORCHID and others.
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7), // unique-local, includes the metadata address fd00:ec2::254
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 9), // link-local fe80::/10 and the old site-local fec0::/10
    (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
];

/// True when a connection to the address asks even in `public` mode (spec 5.5).
pub fn is_private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => private_v4(v4),
        IpAddr::V6(v6) => match embedded_v4(v6) {
            Some(v4) => private_v4(v4),
            None => PRIVATE_V6.iter().any(|&(net, len)| in_prefix(u128::from(v6), u128::from(net), len, 128)),
        },
    }
}

fn private_v4(address: Ipv4Addr) -> bool {
    let bits = u128::from(u32::from(address));
    PRIVATE_V4.iter().any(|&(net, len)| in_prefix(bits, u128::from(u32::from(net)), len, 32))
}

/// The IPv4 address a packet to this IPv6 address ends up at: compatible (`::a.b.c.d`, which covers `::` and `::1`),
/// mapped (`::ffff:a.b.c.d`), translated (`::ffff:0:a.b.c.d`), NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`).
fn embedded_v4(address: Ipv6Addr) -> Option<Ipv4Addr> {
    let bits = u128::from(address);
    let low = Ipv4Addr::from((bits & 0xffff_ffff) as u32);
    let high_96 = bits >> 32;
    if high_96 == 0 || high_96 == 0xffff || high_96 == 0xffff_0000 || high_96 == 0x0064_ff9b_0000_0000_0000_0000 {
        Some(low)
    } else if bits >> 112 == 0x2002 {
        Some(Ipv4Addr::from(((bits >> 80) & 0xffff_ffff) as u32))
    } else {
        None
    }
}

fn in_prefix(bits: u128, net: u128, len: u8, width: u32) -> bool {
    let shift = width - u32::from(len);
    bits >> shift == net >> shift
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn the_private_address_classes_of_the_spec() {
        for a in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd00:ec2::254",
            "::ffff:10.0.0.1",
            "::",
        ] {
            assert!(is_private(a.parse().unwrap()), "{a}");
        }
        for a in ["8.8.8.8", "172.32.0.1", "100.128.0.1", "2606:4700::1111", "::ffff:8.8.8.8"] {
            assert!(!is_private(a.parse().unwrap()), "{a}");
        }
    }

    #[test]
    fn special_purpose_addresses_ask_and_embedded_ipv4_is_judged_by_its_ipv4_address() {
        for a in [
            "0.1.2.3",
            "192.0.2.10",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.251",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            "::10.0.0.1",
            "::127.0.0.1",
            "::ffff:0:192.168.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::10.0.0.1",
            "64:ff9b:1::1",
            "2002:c0a8:0101::1",
            "2001::1",
            "2001:2::1",
            "2001:1f::1",
            "2001:db8::1",
            "3fff::1",
            "fec0::1",
            "ff02::1",
            "100::1",
        ] {
            assert!(is_private(a.parse().unwrap()), "{a}");
        }
        for a in [
            "1.1.1.1",
            "198.20.0.1",
            "223.255.255.255",
            "64:ff9b::808:808",
            "2002:0808:0808::1",
            "2a00:1450::1",
            "2001:200::1",
        ] {
            assert!(!is_private(a.parse().unwrap()), "{a}");
        }
    }
}
