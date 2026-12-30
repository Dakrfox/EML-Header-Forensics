pub fn normalizar(texto: &str) -> Option<String> {
    let d = texto
        .trim()
        .trim_matches(['<', '>', '[', ']', '(', ')', '"', '\'', ';', ',', '.'])
        .to_lowercase();
    let valido = d.len() <= 253
        && d.contains('.')
        && !d.contains("..")
        && d.parse::<std::net::IpAddr>().is_err()
        && d.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_'));
    valido.then_some(d)
}

pub fn de_direccion(direccion: &str) -> Option<String> {
    let cola = direccion.rsplit('@').next()?;
    normalizar(cola)
}

pub fn organizacional(dominio: &str) -> &str {
    psl::domain_str(dominio).unwrap_or(dominio)
}

pub fn sufijo(dominio: &str) -> &str {
    psl::suffix_str(dominio).unwrap_or(dominio)
}

pub fn alineados(a: &str, b: &str) -> bool {
    organizacional(a) == organizacional(b)
}

pub fn comparar(otro: Option<&str>, from: Option<&str>) -> &'static str {
    match (otro, from) {
        (Some(a), Some(b)) if alineados(a, b) => "Sí",
        (Some(_), Some(_)) => "No",
        _ => "No aplica",
    }
}
