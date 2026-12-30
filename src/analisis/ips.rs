use super::{MAX_FILAS, defang, headers::Cabeceras, recibidos};
use crate::modelo::{Celda, Tabla};
use std::{collections::HashSet, net::IpAddr};

pub struct Ip {
    pub ip: IpAddr,
    pub contexto: String,
}

pub fn reunir(c: &Cabeceras, saltos: &[recibidos::Salto], auth: Option<&str>) -> Vec<Ip> {
    let de_saltos = saltos
        .iter()
        .enumerate()
        .filter_map(|(i, s)| Some((s.ip?, format!("Received salto {}", i + 1))));
    let de_auth = auth
        .map(|v| ("authentication-results", v))
        .into_iter()
        .chain(c.primero("received-spf").map(|v| ("received-spf", v)))
        .flat_map(|(nombre, v)| client_ips(v).map(move |ip| (ip, nombre.to_owned())));
    let de_origen = c
        .todos("x-originating-ip")
        .filter_map(recibidos::leer_ip)
        .map(|ip| (ip, "X-Originating-IP".to_owned()));

    let mut vistas = HashSet::new();
    de_saltos
        .chain(de_auth)
        .chain(de_origen)
        .filter(|(ip, _)| vistas.insert(*ip))
        .map(|(ip, contexto)| Ip { ip, contexto })
        .take(MAX_FILAS + 1)
        .collect()
}

fn client_ips(valor: &str) -> impl Iterator<Item = IpAddr> + '_ {
    valor
        .split([' ', ';', '(', ')'])
        .filter_map(|w| w.split_once('='))
        .filter(|(k, _)| {
            k.eq_ignore_ascii_case("client-ip") || k.eq_ignore_ascii_case("smtp.client-ip")
        })
        .filter_map(|(_, v)| recibidos::leer_ip(v))
}

pub fn no_publica(ip: IpAddr) -> bool {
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

pub fn tabla(ips: &[Ip]) -> Tabla {
    let mut tabla = Tabla::nueva(
        "IPs",
        &[
            "IP (defangeada)",
            "PTR / rDNS",
            "ASN",
            "Organización",
            "País",
            "Rango (CIDR)",
            "Reputación (fuente: puntaje)",
            "Listas negras",
            "Consultado (UTC)",
            "Notas",
        ],
    );
    for Ip { ip, .. } in ips {
        let nota = if no_publica(*ip) {
            "IP privada o reservada"
        } else {
            ""
        };
        let mut fila = vec![Celda::auto(defang::defang_ip(ip))];
        fila.extend(std::iter::repeat_with(Celda::online).take(8));
        fila.push(Celda::sugerido(nota));
        tabla.agregar(fila);
    }
    tabla
}
