use eml_header_forensics::{
    analisis::analizar,
    modelo::{Informe, Tabla},
};

const RECEPTOR: &str = "victima.prueba@example.net";

fn informe(correo: &str) -> Informe {
    analizar("p.eml", correo.as_bytes()).expect("correo válido")
}

fn hoja<'a>(i: &'a Informe, nombre: &str) -> &'a Tabla {
    i.tablas.iter().find(|t| t.nombre == nombre).expect("hoja")
}

fn todo(i: &Informe) -> String {
    let celdas = i.tablas.iter().flat_map(|t| t.filas.iter().flatten());
    celdas
        .map(|c| c.valor.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn celda<'a>(i: &'a Informe, nombre: &str, clave: &str, col: usize) -> &'a str {
    let fila = hoja(i, nombre).filas.iter().find(|f| f[0].valor == clave);
    &fila.unwrap_or_else(|| panic!("sin fila {clave}"))[col].valor
}

fn hay_ioc(i: &Informe, tipo: &str, valor: &str) -> bool {
    hoja(i, "IOCs")
        .filas
        .iter()
        .any(|f| f[0].valor == tipo && f[1].valor == valor)
}

fn base64(datos: &str, url: bool) -> String {
    let mut alfabeto = String::from_iter(('A'..='Z').chain('a'..='z').chain('0'..='9'));
    alfabeto.push_str(if url { "-_" } else { "+/" });
    let bits: String = datos.bytes().map(|b| format!("{b:08b}")).collect();
    let mut salida: String = bits
        .as_bytes()
        .chunks(6)
        .map(|c| {
            let grupo = format!("{:0<6}", String::from_utf8_lossy(c));
            let n = usize::from_str_radix(&grupo, 2).expect("binario");
            alfabeto.as_bytes()[n] as char
        })
        .collect();
    while !url && salida.len() % 4 != 0 {
        salida.push('=');
    }
    salida
}

#[test]
fn direccion_del_receptor_codificada() {
    let dato = "id=7;to=Victima.Prueba@Example.NET;fin";
    let b64 = base64(dato, false);
    let b64url = base64(RECEPTOR, true);
    let hex: String = dato.bytes().map(|b| format!("{b:02X}")).collect();
    let porciento: String = RECEPTOR.bytes().map(|b| format!("%{b:02x}")).collect();
    let arroba = "victima.prueba%40example.net";
    let correo = format!(
        "To: {RECEPTOR}\n\
         Received: from {b64url}.example.org by mx.example.net; 5 Jan 2026 10:00:00 +0000\n\
         X-Uno: {b64}\n\
         X-Dos: prefijo-{b64url}\n\
         X-Tres: {hex}\n\
         X-Cuatro: {porciento} {arroba}\n\
         Message-ID: <{b64url}@example.org>\n\
         List-Unsubscribe: <https://baja.example.org/u/{b64}/x>\n\
         \n\
         https://web.example.org/r/{b64url}\n"
    );
    let i = informe(&correo);
    let salida = todo(&i).to_lowercase();
    for codigo in [&b64, &b64url, &hex, &porciento, &arroba.to_owned()] {
        let codigo = codigo.trim_end_matches('=').to_lowercase();
        assert!(!salida.contains(&codigo), "sigue {codigo}");
    }
    let marca = "[codificado: contiene la dirección del receptor]";
    assert!(todo(&i).contains(&format!("X-Uno: {marca}; X-Dos: {marca}")));
    assert!(salida.contains(&format!("/u/{marca}/x")));
    let otro = base64("nada que ocultar aqui", false);
    let i = informe(&format!("To: {RECEPTOR}\nX-Uno: {otro}\n"));
    assert!(todo(&i).contains(&otro));
}

#[test]
fn url_sin_emojis_ni_puntuacion_en_el_host() {
    let i = informe(
        "From: a@example.com\n\n\
         Ven a https://dominio.example.com📍 o a https://otro.example.org, ya.\n\
         IDN: https://señal.example.net/ruta… fin\n",
    );
    assert!(hay_ioc(&i, "url", "hxxps://dominio[.]example[.]com"));
    assert!(hay_ioc(&i, "url", "hxxps://otro[.]example[.]org"));
    assert!(hay_ioc(&i, "url", "hxxps://señal[.]example[.]net/ruta"));
    assert!(hay_ioc(&i, "domain", "dominio[.]example[.]com"));
    assert!(!todo(&i).contains('📍'));
}

#[test]
fn iocs_sin_ips_privadas_ni_reservadas() {
    let mut correo = String::from("From: a@example.com\n");
    for ip in [
        "10.1.2.3",
        "127.0.0.1",
        "100.64.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "IPv6:fe80::1",
        "198.51.100.7",
    ] {
        correo += &format!("Received: from a ([{ip}]) by b; 5 Jan 2026 10:00:00 +0000\n");
    }
    let i = informe(&correo);
    let ips: Vec<_> = hoja(&i, "IOCs")
        .filas
        .iter()
        .filter(|f| f[0].valor == "ip")
        .map(|f| f[1].valor.as_str())
        .collect();
    assert_eq!(ips, ["198[.]51[.]100[.]7"]);
    assert_eq!(hoja(&i, "IPs").filas.len(), 7);
    assert_eq!(
        celda(&i, "IPs", "100[.]64[.]0[.]1", 9),
        "IP privada o reservada"
    );
}

#[test]
fn dominio_suplantado_no_es_ioc() {
    let i = informe(
        "From: a@example.org\nContent-Type: text/html\n\n\
         <a href=\"https://malo.example.org/x\"><b>https://www.banco.example.com/entrar</b></a>\n\
         <a href=\"https://malo.example.org/y\">tienda.example.net</a>\n",
    );
    assert!(hay_ioc(&i, "url", "hxxps://malo[.]example[.]org/x"));
    let iocs: Vec<_> = hoja(&i, "IOCs").filas.iter().map(|f| &f[1].valor).collect();
    assert!(
        !iocs
            .iter()
            .any(|v| v.contains("banco") || v.contains("example[.]com") || v.contains("tienda")),
        "{iocs:?}"
    );
    for dominio in ["example[.]com", "example[.]net"] {
        let nota = celda(&i, "Dominios", dominio, 10);
        assert!(
            nota.starts_with("Texto visible de un enlace, no es su destino"),
            "{nota}"
        );
    }
    assert!(todo(&i).contains("muestra www[.]banco[.]example[.]com pero apunta a"));
}

#[test]
fn dominios_agrupados_por_registrable() {
    let i = informe(
        "To: x@destino.net\nFrom: a@correo.example.com\nReply-To: b@example.com\n\
         Message-ID: <1@mta.envios.com.co>\n",
    );
    let nombres: Vec<_> = hoja(&i, "Dominios")
        .filas
        .iter()
        .map(|f| &f[0].valor)
        .collect();
    assert_eq!(nombres, ["example[.]com", "envios[.]com[.]co"]);
    assert_eq!(celda(&i, "Dominios", "example[.]com", 1), "From; Reply-To");
    assert_eq!(
        celda(&i, "Dominios", "example[.]com", 10),
        "Hosts vistos: correo[.]example[.]com; example[.]com"
    );
}

#[test]
fn zona_con_nombre_y_offset_no_avisa() {
    let i = informe(
        "Received: by c; 5 Jan 2026 10:00:00 -0800 (PST)\n\
         Date: Mon, 5 Jan 2026 10:00:00 -0800 (PST)\n",
    );
    assert!(!todo(&i).contains("Zona"), "{}", todo(&i));
    let i = informe("Received: by c; 5 Jan 2026 10:00:00 PST\n");
    assert!(todo(&i).contains("salto 1 (PST)"));
}

#[test]
fn arc_sin_resultado_usa_el_sello_mas_reciente() {
    let i = informe(
        "Authentication-Results: mx.example.net; spf=pass\n\
         ARC-Seal: i=1; cv=none; d=uno.example.net\n\
         ARC-Seal: i=2; cv=pass; d=dos.example.net\n",
    );
    assert_eq!(celda(&i, "Autenticación", "ARC", 1), "pass");
    assert_eq!(celda(&i, "Autenticación", "ARC", 3), "dos[.]example[.]net");
}

#[test]
fn ipv6_defangeada_en_todas_partes_sin_tocar_horas() {
    let i = informe(
        "Received: by 2001:db8:a05::5 with SMTP; 5 Jan 2026 10:20:30 +0000\n\
         X-Received: by 2001:db8::9 with SMTP id z; Mon, 5 Jan 2026 10:20:30 +0000\n",
    );
    assert_eq!(
        hoja(&i, "Ruta").filas[0][1].valor,
        "2001[:]db8[:]a05[:][:]5"
    );
    let otros = celda(&i, "Identidades", "Otros X- headers", 1);
    assert!(otros.contains("by 2001[:]db8[:][:]9 with"), "{otros}");
    assert!(otros.contains("10:20:30"), "{otros}");
}
