//! The registry connector's resolver: names that resolve to an
//! address that is not public are refused, unless the operator named them.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::sync::Arc;

use aws_smithy_runtime_api::client::dns::{DnsFuture, ResolveDns, ResolveDnsError};

use crate::egress::normalize;

/// The reason a request to a host that resolves to a non-public address is refused.
pub const NOT_PUBLIC: &str = "the host resolves to an address that is not public";

/// The registry connector's DNS resolver: a host any of whose addresses is not
/// public is refused, unless the operator named it. The connection uses the addresses checked
/// here, so a second lookup cannot answer differently.
#[derive(Debug, Clone)]
pub struct PublicResolver {
    exempt: Arc<BTreeSet<String>>,
}

/// The resolver's refusal, which a failed connection carries as its cause.
#[derive(Debug)]
pub struct NotPublicError;

impl fmt::Display for NotPublicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(NOT_PUBLIC)
    }
}

impl std::error::Error for NotPublicError {}

/// Whether `error`, or anything that caused it, is the resolver's refusal.
pub fn caused_by_not_public(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut cause = Some(error);
    while let Some(error) = cause {
        if error.is::<NotPublicError>() {
            return true;
        }
        cause = error.source();
    }
    false
}

impl PublicResolver {
    /// A resolver that exempts `exempt`, the hosts the operator named.
    pub fn new(exempt: impl IntoIterator<Item = String>) -> Self {
        Self {
            exempt: Arc::new(exempt.into_iter().map(|h| normalize(&h)).collect()),
        }
    }

    /// `host`'s addresses, or why they may not be used.
    async fn resolve(&self, host: String) -> Result<Vec<IpAddr>, ResolveDnsError> {
        let lookup = host.clone();
        let addresses = tokio::task::spawn_blocking(move || {
            (lookup.as_str(), 443)
                .to_socket_addrs()
                .map(|found| found.map(|a| a.ip()).collect::<Vec<_>>())
        })
        .await
        .map_err(ResolveDnsError::new)?
        .map_err(ResolveDnsError::new)?;
        if !self.exempt.contains(&host) && !addresses.iter().all(|a| is_public(*a)) {
            return Err(ResolveDnsError::new(NotPublicError));
        }
        Ok(addresses)
    }
}

impl ResolveDns for PublicResolver {
    fn resolve_dns<'a>(&'a self, name: &'a str) -> DnsFuture<'a> {
        DnsFuture::new(self.resolve(normalize(name)))
    }
}

/// Whether `address` is a public one: not loopback, private, link-local, carrier-grade NAT,
/// unique-local, unspecified, multicast, reserved or set aside for documentation and
/// benchmarks, in IPv4, IPv6, or IPv4 within IPv6 (NAT64 and 6to4); and no IPv4-mapped IPv6
/// address at all.
pub fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    let refused = a == 0 // "this network", the unspecified address among it
        || a == 10
        || (a == 100 && (64..128).contains(&b)) // carrier-grade NAT, 100.64.0.0/10
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments, 192.0.0.0/24
        || (a == 192 && b == 0 && c == 2) // documentation
        || (a == 192 && b == 88 && c == 99) // the retired 6to4 relay anycast
        || (a == 192 && b == 168)
        || (a == 198 && (18..20).contains(&b)) // benchmarking, 198.18.0.0/15
        || (a == 198 && b == 51 && c == 100) // documentation
        || (a == 203 && b == 0 && c == 113) // documentation
        || a >= 224; // multicast, reserved and broadcast
    !refused
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    let segments = address.segments();
    let embedded = |high: u16, low: u16| {
        let [a, b] = high.to_be_bytes();
        let [c, d] = low.to_be_bytes();
        Ipv4Addr::new(a, b, c, d)
    };
    match segments {
        // IPv4-mapped, ::ffff:0:0/96: never an address a name should resolve to.
        [0, 0, 0, 0, 0, 0xffff, _, _] => false,
        // NAT64's well-known prefix, 64:ff9b::/96.
        [0x64, 0xff9b, 0, 0, 0, 0, high, low] => is_public_v4(embedded(high, low)),
        // 6to4, 2002::/16.
        [0x2002, high, low, ..] => is_public_v4(embedded(high, low)),
        // IETF protocol assignments (Teredo among them) and documentation.
        [0x2001, second, ..] if second < 0x0200 || second == 0x0db8 => false,
        // Documentation, 3fff::/20.
        [0x3fff, second, ..] if second < 0x1000 => false,
        // Global unicast, 2000::/3. Everything else, loopback, unspecified, IPv4-compatible,
        // unique-local, link-local, site-local and multicast among it, is not public.
        [first, ..] => first & 0xe000 == 0x2000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        match text.parse() {
            Ok(ip) => ip,
            Err(e) => unreachable!("test address {text}: {e}"),
        }
    }

    #[test]
    fn public_addresses_are_public() {
        for address in [
            "1.1.1.1",
            "3.5.140.2",
            "54.230.10.1",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.1",
            "192.169.0.1",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
            "2600:1f14::1",
            "2a03:2880:f12f:83:face:b00c::25de",
            "64:ff9b::808:808",
            "2002:808:808::1",
            "2001:4860:4860::8888",
            "3fff:1000::1",
            "192.88.98.1",
        ] {
            assert!(is_public(ip(address)), "{address} was refused");
        }
    }

    #[test]
    fn other_addresses_are_not_public() {
        for address in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:8.8.8.8",
            "::ffff:10.1.2.3",
            "::ffff:169.254.169.254",
            "64:ff9b::a00:1",
            "2002:a00:1::1",
            "2002:7f00:1::",
            "2001::1",
            "2001:db8::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "3fff::1",
            "3fff:fff::1",
            "192.88.99.1",
            "fec0::1",
            "ff02::1",
            "100::1",
            "4000::1",
        ] {
            assert!(!is_public(ip(address)), "{address} was accepted");
        }
    }

    #[tokio::test]
    async fn a_host_resolving_to_a_private_address_is_refused_unless_the_operator_named_it() {
        let resolver = PublicResolver::new(["registry.example.com".to_owned()]);
        let refused = resolver.resolve_dns("localhost").await;
        assert!(refused.is_err_and(|error| caused_by_not_public(&error)));

        let exempt = PublicResolver::new(["LOCALHOST.".to_owned()]);
        let resolved = exempt.resolve_dns("localhost").await;
        assert!(
            resolved.is_ok_and(|addresses| addresses.iter().any(IpAddr::is_loopback)),
            "a host the operator named resolves to whatever it resolves to"
        );
    }
}
