pub const OMITIDOS: &str = "?[parámetros omitidos]";

fn siguiente(bytes: &[u8], mut desde: usize) -> Option<usize> {
    while desde + 7 <= bytes.len() {
        let cola = &bytes[desde..];
        let empieza = |p: &[u8]| {
            cola.get(..p.len())
                .is_some_and(|c| c.eq_ignore_ascii_case(p))
        };
        if empieza(b"http://") || empieza(b"https://") {
            return Some(desde);
        }
        desde += 1;
    }
    None
}

pub fn rangos(texto: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut desde = 0;
    std::iter::from_fn(move || {
        let inicio = siguiente(texto.as_bytes(), desde)?;
        let resto = &texto[inicio..];
        let corta = |c: char| c.is_whitespace() || c.is_control() || "<>\"'`".contains(c);
        let esquema = resto.find("://").map_or(0, |i| i + 3);
        let autoridad = resto[esquema..]
            .find(|c| corta(c) || "/\\?#".contains(c))
            .map_or(resto.len(), |i| esquema + i);
        let valido = fin_valido(&resto[..autoridad]);
        let largo = if valido < autoridad {
            valido
        } else {
            resto[autoridad..]
                .find(corta)
                .map_or(resto.len(), |i| autoridad + i)
        };
        let largo = texto[inicio..inicio + largo]
            .trim_end_matches(['.', ',', ';', ':', ')', '}', '!', '?', '…', '”', '’', '»'])
            .len();
        let mut url = &texto[inicio..inicio + largo];
        if !url.contains('[') {
            url = url.trim_end_matches(']');
        }
        let largo = url.len();
        desde = inicio + largo.max(1);
        Some((inicio, inicio + largo))
    })
}

pub fn sanear(url: &str) -> String {
    let (cabeza, cola) = match url.find(['?', '#']) {
        Some(i) => (&url[..i], true),
        None => (url, false),
    };
    let mut salida = match cabeza.split_once("://") {
        Some((esquema, resto)) => {
            let fin = resto.find(['/', '\\']).unwrap_or(resto.len());
            let (autoridad, ruta) = resto.split_at(fin);
            let host = autoridad.rsplit('@').next().unwrap_or(autoridad);
            format!("{esquema}://{host}{ruta}")
        }
        None => cabeza.to_owned(),
    };
    if cola {
        salida.push_str(OMITIDOS);
    }
    salida
}

pub fn sanear_en_texto(texto: &str) -> String {
    let trozos: Vec<String> = texto.split(OMITIDOS).map(sanear_tramo).collect();
    trozos.join(OMITIDOS)
}

fn sanear_tramo(texto: &str) -> String {
    let mut salida = String::with_capacity(texto.len());
    let mut previo = 0;
    for (inicio, fin) in rangos(texto) {
        salida.push_str(&texto[previo..inicio]);
        salida.push_str(&sanear(&texto[inicio..fin]));
        previo = fin;
    }
    salida.push_str(&texto[previo..]);
    sanear_mailto(&salida)
}

fn sanear_mailto(texto: &str) -> String {
    let minusculas = texto.to_ascii_lowercase();
    let mut salida = String::with_capacity(texto.len());
    let mut previo = 0;
    for (inicio, _) in minusculas.match_indices("mailto:") {
        if inicio < previo {
            continue;
        }
        let fin = texto[inicio..]
            .find(|c: char| c.is_whitespace() || "<>\"',;".contains(c))
            .map_or(texto.len(), |i| inicio + i);
        salida.push_str(&texto[previo..inicio]);
        salida.push_str(&sanear(&texto[inicio..fin]));
        previo = fin;
    }
    salida.push_str(&texto[previo..]);
    salida
}

pub fn host(url: &str) -> Option<String> {
    let (_, resto) = url.split_once("://")?;
    let resto = &url[url.len() - resto.len()..fin_valido(url).max(url.len() - resto.len())];
    let autoridad = resto.split(['/', '\\', '?', '#']).next()?;
    let host = autoridad.rsplit('@').next()?;
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next()?,
        None => host.split(':').next()?,
    };
    let host = host.trim_end_matches('.').to_lowercase();
    (!host.is_empty()).then_some(host)
}

fn fin_valido(url: &str) -> usize {
    let Some(esquema) = url.find("://").map(|i| i + 3) else {
        return url.len();
    };
    let resto = &url[esquema..];
    let autoridad = &resto[..resto.find(['/', '\\', '?', '#']).unwrap_or(resto.len())];
    let host = autoridad.rfind('@').map_or(0, |i| i + 1);
    match autoridad[host..].find(|c| !de_host(c)) {
        Some(0) if host == 0 => 0,
        Some(i) => esquema + host + i,
        None => url.len(),
    }
}

fn de_host(c: char) -> bool {
    c.is_alphanumeric()
        || "-._:[]%".contains(c)
        || matches!(c, '\u{300}'..='\u{36F}' | '\u{591}'..='\u{5C7}' | '\u{64B}'..='\u{65F}'
            | '\u{900}'..='\u{DFF}' | '\u{E31}'..='\u{E4E}')
}

pub fn resolver(valor: &str, base: Option<&str>) -> Option<String> {
    let v: String = valor
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let v = v.trim_matches(|c: char| c <= ' ');
    let esquema = v.split_once(':').filter(|(e, _)| {
        e.starts_with(|c: char| c.is_ascii_alphabetic())
            && e.chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    });
    let absoluta = match esquema {
        Some((e, resto)) if ["http", "https"].iter().any(|h| e.eq_ignore_ascii_case(h)) => {
            format!(
                "{}://{}",
                e.to_ascii_lowercase(),
                resto.trim_start_matches(['/', '\\'])
            )
        }
        Some(_) => return None,
        None => relativa(v, base)?,
    };
    Some(normalizar_absoluta(&absoluta))
}

fn relativa(v: &str, base: Option<&str>) -> Option<String> {
    if v.is_empty() {
        return None;
    }
    let esquema = base.and_then(|b| b.split_once("://")).map(|(e, _)| e);
    let v = v.replace('\\', "/");
    if let Some(resto) = v.strip_prefix("//") {
        let resto = resto.trim_start_matches('/');
        return Some(format!("{}://{resto}", esquema.unwrap_or("https")));
    }
    let base = base?;
    let base = &base[..base.find(['?', '#']).unwrap_or(base.len())];
    let autoridad = base.find("://")? + 3;
    let raiz = base[autoridad..]
        .find('/')
        .map_or(base.len(), |i| autoridad + i);
    Some(if v.starts_with('/') {
        format!("{}{v}", &base[..raiz])
    } else if v.starts_with(['?', '#']) {
        format!("{base}{v}")
    } else {
        let carpeta = base[raiz..].rfind('/').map_or(raiz, |i| raiz + i);
        format!("{}/{v}", &base[..carpeta])
    })
}

fn normalizar_absoluta(url: &str) -> String {
    let corte = url.find(['?', '#']).unwrap_or(url.len());
    let cabeza = url[..corte].replace('\\', "/");
    let (esquema, resto) = cabeza.split_once("://").unwrap_or(("https", &cabeza));
    let fin = resto.find('/').unwrap_or(resto.len());
    let (autoridad, ruta) = resto.split_at(fin);
    let autoridad = decodificar_porciento(autoridad).replace(['。', '．', '｡'], ".");
    format!("{esquema}://{autoridad}{ruta}{}", &url[corte..])
        .replace(' ', "%20")
        .replace('"', "%22")
        .replace('<', "%3C")
        .replace('>', "%3E")
}

fn decodificar_porciento(texto: &str) -> String {
    let mut bytes = Vec::with_capacity(texto.len());
    let mut resto = texto.as_bytes();
    while let Some((&b, cola)) = resto.split_first() {
        let codigo = (b == b'%')
            .then(|| cola.get(..2))
            .flatten()
            .and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
        bytes.push(codigo.unwrap_or(b));
        resto = &cola[if codigo.is_some() { 2 } else { 0 }..];
    }
    String::from_utf8_lossy(&bytes).into_owned()
}
