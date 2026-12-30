use super::{MAX_ROWS, defang, headers::Headers, received};
use crate::model::{Cell, Table};
use std::{collections::HashSet, net::IpAddr};

pub struct Ip {
    pub ip: IpAddr,
    pub context: String,
}

pub fn collect(h: &Headers, hops: &[received::Hop], auth: Option<&str>) -> Vec<Ip> {
    let from_hops = hops
        .iter()
        .enumerate()
        .filter_map(|(i, s)| Some((s.ip?, format!("Received hop {}", i + 1))));
    let from_auth = auth
        .map(|v| ("authentication-results", v))
        .into_iter()
        .chain(h.first("received-spf").map(|v| ("received-spf", v)))
        .flat_map(|(name, v)| client_ips(v).map(move |ip| (ip, name.to_owned())));
    let from_origin = h
        .all("x-originating-ip")
        .filter_map(received::parse_ip)
        .map(|ip| (ip, "X-Originating-IP".to_owned()));

    let mut seen = HashSet::new();
    from_hops
        .chain(from_auth)
        .chain(from_origin)
        .filter(|(ip, _)| seen.insert(*ip))
        .map(|(ip, context)| Ip { ip, context })
        .take(MAX_ROWS + 1)
        .collect()
}

fn client_ips(value: &str) -> impl Iterator<Item = IpAddr> + '_ {
    value
        .split([' ', ';', '(', ')'])
        .filter_map(|w| w.split_once('='))
        .filter(|(k, _)| {
            k.eq_ignore_ascii_case("client-ip") || k.eq_ignore_ascii_case("smtp.client-ip")
        })
        .filter_map(|(_, v)| received::parse_ip(v))
}

pub fn is_non_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || a == 0
                || (a == 100 && (64..128).contains(&b))
                || (a, b, c) == (192, 0, 0)
                || (a == 198 && (b == 18 || b == 19))
                || a >= 240
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
                || v6.segments()[0] & 0xffc0 == 0xfec0
        }
    }
}

pub fn table(ips: &[Ip]) -> Table {
    let mut table = Table::new(
        "IPs",
        &[
            "IP (defanged)",
            "PTR / rDNS",
            "ASN",
            "Organization",
            "Country",
            "Range (CIDR)",
            "Reputation (source: score)",
            "Blocklists",
            "Queried (UTC)",
            "Notes",
        ],
    );
    for Ip { ip, .. } in ips {
        let note = if is_non_public(*ip) {
            "Private or reserved IP"
        } else {
            ""
        };
        let mut row = vec![Cell::auto(defang::defang_ip(ip))];
        row.extend(std::iter::repeat_with(Cell::online).take(8));
        row.push(Cell::suggested(note));
        table.push(row);
    }
    table
}
