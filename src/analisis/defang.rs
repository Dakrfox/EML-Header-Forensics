pub fn defang(texto: &str) -> String {
    defang_simple(&defang_ipv6(texto))
}

fn defang_simple(texto: &str) -> String {
    let mut salida = String::with_capacity(texto.len());
    let mut resto = texto;
    while let Some(c) = resto.chars().next() {
        let ya_hecho = resto.starts_with("[.]") || resto.starts_with("[@]");
        let es_http = resto
            .as_bytes()
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"http"));
        let avance = if ya_hecho {
            salida.push_str(&resto[..3]);
            3
        } else if es_http {
            let mayuscula = resto.as_bytes()[1] == b'T';
            salida.push_str(&resto[..1]);
            salida.push_str(if mayuscula { "XX" } else { "xx" });
            salida.push_str(&resto[3..4]);
            4
        } else {
            match c {
                '.' => salida.push_str("[.]"),
                '@' => salida.push_str("[@]"),
                _ => salida.push(c),
            }
            c.len_utf8()
        };
        resto = &resto[avance..];
    }
    salida
}

fn defang_ipv6(texto: &str) -> String {
    let parte = |c: char| c.is_ascii_alphanumeric() || c == ':' || c == '.';
    let mut salida = String::with_capacity(texto.len());
    let mut resto = texto;
    while !resto.is_empty() {
        let largo = resto.find(|c| !parte(c)).unwrap_or(resto.len());
        let (palabra, cola) = resto.split_at(largo);
        salida.push_str(&con_ipv6(palabra));
        let separadores = cola.find(parte).unwrap_or(cola.len());
        salida.push_str(&cola[..separadores]);
        resto = &cola[separadores..];
    }
    salida
}

fn con_ipv6(palabra: &str) -> String {
    let prefijo = match palabra.get(..5) {
        Some(p) if p.eq_ignore_ascii_case("ipv6:") => 5,
        _ => 0,
    };
    let mut ip = palabra[prefijo..].trim_end_matches('.');
    if ip.ends_with(':') && !ip.ends_with("::") {
        ip = &ip[..ip.len() - 1];
    }
    let es_ip = ip.len() > 2 && ip.parse::<std::net::Ipv6Addr>().is_ok();
    if !es_ip {
        return palabra.to_owned();
    }
    let (antes, despues) = (&palabra[..prefijo], &palabra[prefijo + ip.len()..]);
    format!("{antes}{}{despues}", ip.replace(':', "[:]"))
}

pub fn defang_ip(ip: &std::net::IpAddr) -> String {
    defang(&ip.to_string())
}
