use eml_header_forensics::{
    analisis::{ErrorAnalisis, analizar, bitacora},
    modelo::{Informe, Origen, Tabla},
};

const SHA_CONOCIDO: &str = "89d93ec5fe569a684be311ce3f88c5d88c692c3dbded53a665cb2da88461e4f1";

const COMPLETO: &str = "\
Delivered-To: victima.prueba@example.net
Received: by mx.example.net with SMTP id abc; Mon, 5 Jan 2026 12:30:00 +0000
Received: from relay.example.org (relay.example.org [198.51.100.7])
\t(using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384)
\tby mx.example.net (Postfix) with ESMTPS id 1
\tfor <victima.prueba@example.net>; Mon, 5 Jan 2026 04:00:05 -0800 (PST)
Received: from [10.0.0.5] (unknown [IPv6:2001:db8::1])
  by relay.example.org with ESMTPSA id 2 (envelope-from <rebote@envios.example.org>);
  Mon, 5 Jan 2026 17:30:10 +0530
Authentication-Results: mx.example.net;
 dkim=fail (firma mala; dkim=pass) header.i=@otro.example.org header.s=s2;
 dkim=pass header.d=example.com header.s=s1;
 spf=softfail (dominio x; client-ip=203.0.113.9) smtp.mailfrom=rebote@envios.example.org;
 dmarc=fail (p=REJECT) header.from=example.com
Authentication-Results: interno.example.org; spf=pass smtp.mailfrom=x@example.com
DKIM-Signature: v=1; a=rsa-sha256; d=otro.example.org; s=s2;
 b=AAAA
DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=s1; b=BBBB
DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=s3; b=CCCC
ARC-Seal: i=1; cv=none; d=sello.example.net; s=arc; b=DDDD
ARC-Authentication-Results: i=1; mx.example.net; spf=pass
X-Originating-IP: [192.0.2.44]
X-Destino: rebote+victima.prueba=example.net@envios.example.org
Return-Path: <rebote@envios.example.org>
From: =?utf-8?q?Soporte_T=C3=A9cnico?= <soporte@example.com>
Reply-To: otra@example.org
To: Persona <victima.prueba@example.net>
Subject: =?utf-8?B?RmFjdHVyYQ==?= =?iso-8859-1?Q?_n=FAmero?= 7 para victima.prueba@example.net
Subject: segundo asunto
Date: Mon, 5 Jan 2026 04:00:00 -0800
Message-ID: <123@generador.example.net>
List-Unsubscribe: <https://baja.example.org/u?t=SECRETO>, <mailto:baja@example.org?subject=x>
X-Mailer: PHPMailer 6.1
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=zz

--zz
Content-Type: text/html; charset=utf-8

<html><a href=\"https://malo.example.org/login?user=victima.prueba@example.net\">https://www.example.com/cuenta</a>
<img src=\"http://pixel.example.net/p.gif?id=9\" width=\"1\" height=\"1\">
Escribe a ayuda@example.org</html>
--zz
Content-Type: application/octet-stream
Content-Disposition: attachment; filename=\"abc.txt\"
Content-Transfer-Encoding: base64

YWJj
--zz--
";

fn informe(correo: &str) -> Informe {
    analizar("C:\\tmp\\prueba.eml", correo.as_bytes()).expect("correo válido")
}

fn hoja<'a>(i: &'a Informe, nombre: &str) -> &'a Tabla {
    i.tablas.iter().find(|t| t.nombre == nombre).expect("hoja")
}

fn columna(t: &Tabla, n: usize) -> Vec<&str> {
    t.filas.iter().map(|f| f[n].valor.as_str()).collect()
}

fn celda<'a>(i: &'a Informe, nombre: &str, clave: &str, col: usize) -> &'a str {
    let fila = hoja(i, nombre).filas.iter().find(|f| f[0].valor == clave);
    &fila.expect("fila")[col].valor
}

fn todo(i: &Informe) -> String {
    let celdas = i.tablas.iter().flat_map(|t| t.filas.iter().flatten());
    celdas
        .map(|c| c.valor.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn diez_hojas_en_orden_y_filas_bien_formadas() {
    let i = informe(COMPLETO);
    let nombres: Vec<_> = i.tablas.iter().map(|t| t.nombre.as_str()).collect();
    assert_eq!(
        nombres,
        [
            "Caso",
            "Ruta",
            "Autenticación",
            "Identidades",
            "DNS",
            "IPs",
            "Dominios",
            "IOCs",
            "Hallazgos",
            "Bitácora"
        ]
    );
    for t in &i.tablas {
        assert!(
            t.filas.iter().all(|f| f.len() == t.columnas.len()),
            "{}",
            t.nombre
        );
    }
    assert_eq!(
        hoja(&i, "Identidades").columnas[3],
        "¿Mismo dominio que el From?"
    );
    assert!(hoja(&i, "DNS").filas.is_empty());
}

#[test]
fn sha256_contra_valor_conocido_y_datos_del_caso() {
    let i = informe("From: a@example.com\n");
    assert_eq!(celda(&i, "Caso", "SHA-256", 1), SHA_CONOCIDO);
    assert_eq!(celda(&i, "Caso", "Tamaño (bytes)", 1), "20");
    assert_eq!(celda(&i, "Caso", "Nombre del archivo", 1), "prueba.eml");
    assert_eq!(celda(&i, "Caso", "Fecha del correo (Date)", 1), "");
    assert!(hoja(&i, "Ruta").filas.is_empty());
    assert!(celda(&i, "Caso", "Inicio del análisis (UTC)", 1).ends_with('Z'));
}

#[test]
fn errores_claros() {
    assert_eq!(analizar("a.eml", b""), Err(ErrorAnalisis::Vacio));
    for basura in [
        "hola mundo\n",
        "Nota: algo\n\ncuerpo",
        "\n\n\n",
        "\u{0}\u{1}\u{2}",
    ] {
        assert_eq!(
            analizar("a.eml", basura.as_bytes()),
            Err(ErrorAnalisis::NoEsCorreo)
        );
    }
}

#[test]
fn ruta_con_utc_delta_e_ips() {
    let i = informe(COMPLETO);
    let t = hoja(&i, "Ruta");
    assert_eq!(columna(t, 0), ["1", "2", "3"]);
    assert_eq!(
        columna(t, 6),
        [
            "2026-01-05T12:00:10Z",
            "2026-01-05T12:00:05Z",
            "2026-01-05T12:30:00Z"
        ]
    );
    assert_eq!(columna(t, 7), ["", "-00:00:05", "+00:29:55"]);
    assert_eq!(
        columna(t, 3),
        ["2001[:]db8[:][:]1", "198[.]51[.]100[.]7", ""]
    );
    assert_eq!(t.filas[1][1].valor, "mx[.]example[.]net");
    assert_eq!(t.filas[1][8].valor, "ESMTPS (TLSv1[.]3)");
    assert_eq!(
        t.filas[0][10].valor,
        "El más antiguo: el Received de más abajo"
    );
    assert_eq!(t.filas[1][10].origen, Origen::Analista);
    assert!(!todo(&i).contains("Zona"), "PST junto a -0800 es normal");
}

#[test]
fn fechas_invalidas_sin_zona_y_muchos_saltos() {
    let mut correo = String::from("Received: by a.example.com; ayer por la tarde\n");
    correo += "Received: by b.example.com; 5 Jan 2026 10:00:00\n";
    correo += "Received: by c.example.com; 5 Jan 2026 10:00:00 -0000\n";
    for _ in 0..9 {
        correo += "Received: by d.example.com; 5 Jan 2026 08:00:00 +0000\n";
    }
    correo += "Date: no es fecha\n";
    let i = informe(&correo);
    let t = hoja(&i, "Ruta");
    assert_eq!(t.filas.len(), 12);
    assert_eq!(t.filas[11][6].valor, "FECHA INVÁLIDA: ayer por la tarde");
    assert_eq!(t.filas[11][7].valor, "");
    assert_eq!(
        t.filas[10][6].valor,
        "2026-01-05T10:00:00Z (zona desconocida)"
    );
    assert_eq!(
        t.filas[9][6].valor,
        "2026-01-05T10:00:00Z (zona desconocida)"
    );
    assert_eq!(
        celda(&i, "Caso", "Fecha del correo (Date)", 1),
        "no es fecha"
    );
    assert!(columna(hoja(&i, "Bitácora"), 1).contains(&"Error de parseo"));
}

#[test]
fn autenticacion_asocia_firmas_por_identidad() {
    let i = informe(COMPLETO);
    let fila = |m: &str, c| celda(&i, "Autenticación", m, c).to_owned();
    assert_eq!(fila("SPF", 1), "softfail");
    assert_eq!(fila("SPF", 3), "envios[.]example[.]org");
    assert_eq!(fila("SPF", 5), "No");
    assert_eq!(fila("DKIM (firma 1)", 1), "fail");
    assert_eq!(fila("DKIM (firma 1)", 5), "No");
    assert_eq!(fila("DKIM (firma 2, si hay)", 1), "pass");
    assert_eq!(fila("DKIM (firma 2, si hay)", 4), "d=example[.]com; s=s1");
    assert_eq!(fila("DKIM (firma 2, si hay)", 5), "Sí");
    assert_eq!(fila("DMARC", 1), "fail");
    assert_eq!(fila("DMARC", 5), "Sí");
    assert_eq!(fila("ARC", 1), "none");
    assert_eq!(fila("ARC", 3), "sello[.]example[.]net");
    assert!(fila("ARC", 4).starts_with("cv=none; i=1;"));
    assert_eq!(fila("ARC", 5), "No aplica");
    let bitacora = todo(&i);
    assert!(bitacora.contains("Hay 3 firmas DKIM"));
    assert!(bitacora.contains("Hay 2 Authentication-Results"));
}

#[test]
fn identidades_y_asunto() {
    let i = informe(COMPLETO);
    let id = |c: &str, n| celda(&i, "Identidades", c, n).to_owned();
    assert_eq!(id("From (nombre visible)", 1), "Soporte Técnico");
    assert_eq!(id("Reply-To", 2), "example[.]org");
    assert_eq!(id("Reply-To", 3), "No");
    assert_eq!(id("Return-Path", 3), "No");
    assert_eq!(id("Sender", 3), "No aplica");
    assert_eq!(
        id("envelope-from (en un Received)", 2),
        "envios[.]example[.]org"
    );
    assert_eq!(id("Message-ID", 2), "generador[.]example[.]net");
    assert_eq!(id("X-Mailer / User-Agent", 1), "PHPMailer 6[.]1");
    assert!(id("Otros X- headers", 1).contains("X-Originating-IP: [192[.]0[.]2[.]44]"));
    assert!(id("List-Unsubscribe", 1).contains("?[parámetros omitidos]"));
    assert!(!todo(&i).contains("omitidos] omitidos"));
    let asunto = celda(&i, "Caso", "Asunto", 1);
    assert!(
        asunto.starts_with("Factura número 7 para vi***[@]"),
        "{asunto}"
    );
}

#[test]
fn privacidad_y_defang() {
    let i = informe(COMPLETO);
    let texto = todo(&i);
    assert_eq!(celda(&i, "Identidades", "To", 1), "vi***[@]***le[.]net");
    assert_eq!(
        celda(&i, "Caso", "Cuenta receptora", 1),
        "vi***[@]***le[.]net"
    );
    for prohibido in [
        "victima.prueba",
        "victima[.]prueba",
        "SECRETO",
        "user=",
        "id=9",
        "http",
    ] {
        assert!(!texto.contains(prohibido), "aparece {prohibido}");
    }
    for t in i
        .tablas
        .iter()
        .filter(|t| !["Caso", "Bitácora"].contains(&t.nombre.as_str()))
    {
        for c in t
            .filas
            .iter()
            .flatten()
            .filter(|c| c.origen != Origen::Fijo)
        {
            let resto = c.valor.replace("[.]", "").replace("[@]", "");
            assert!(!resto.contains(['.', '@']), "{}: {}", t.nombre, c.valor);
        }
    }
}

#[test]
fn ips_dominios_e_iocs() {
    let i = informe(COMPLETO);
    let ips = hoja(&i, "IPs");
    assert_eq!(
        columna(ips, 0),
        [
            "2001[:]db8[:][:]1",
            "198[.]51[.]100[.]7",
            "203[.]0[.]113[.]9",
            "192[.]0[.]2[.]44"
        ]
    );
    assert!(columna(ips, 9).iter().all(|n| n.is_empty()));
    assert_eq!(
        celda(&i, "Dominios", "example[.]org", 1),
        "Return-Path / Sender; Reply-To; List-Unsubscribe; DKIM d=; HELO / PTR; Enlace en el cuerpo"
    );
    assert_eq!(celda(&i, "Dominios", "example[.]com", 1), "From; DKIM d=");

    let iocs = hoja(&i, "IOCs");
    let hay = |tipo: &str, valor: &str| {
        iocs.filas
            .iter()
            .any(|f| f[0].valor == tipo && f[1].valor == valor)
    };
    assert!(hay(
        "url",
        "hxxps://malo[.]example[.]org/login?[parámetros omitidos]"
    ));
    assert!(hay("email", "ayuda[@]example[.]org"));
    assert!(hay("filename", "abc[.]txt"));
    assert!(hay("md5", "900150983cd24fb0d6963f7d28e17f72"));
    assert!(hay("sha1", "a9993e364706816aba3e25717850c26c9cd0d89d"));
    assert!(hay(
        "sha256",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    ));
    assert!(!hay("domain", "example[.]net"));
}

#[test]
fn ips_privadas_con_nota() {
    let correo = "From: a@example.com\n\
        Received: from a ([192.168.1.1]) by b; 5 Jan 2026 10:00:00 +0000\n\
        Received: from a ([IPv6:fe80::1]) by b; 5 Jan 2026 10:00:00 +0000\n\
        Received: from a ([172.20.0.1]) by b; 5 Jan 2026 10:00:00 +0000\n";
    let i = informe(correo);
    assert_eq!(columna(hoja(&i, "IPs"), 9), ["IP privada o reservada"; 3]);
}

#[test]
fn hallazgos_sugeridos() {
    let i = informe(COMPLETO);
    let textos = columna(hoja(&i, "Hallazgos"), 1).join("\n");
    for esperado in [
        "Reply-To usa otro dominio",
        "muestra www[.]example[.]com pero apunta a malo[.]example[.]org",
        "1x1",
        "retrocede",
        "SPF: el receptor reporta softfail",
        "DKIM (firma 1): el receptor reporta fail",
        "DMARC: el receptor reporta fail",
    ] {
        assert!(textos.contains(esperado), "falta {esperado} en {textos}");
    }
    assert!(
        columna(hoja(&i, "Hallazgos"), 3)
            .iter()
            .all(|e| *e == "Hipótesis")
    );
    let lento = "From: a@example.com\n\
        Received: by b; 5 Jan 2026 12:00:00 +0000\n\
        Received: by a; 5 Jan 2026 10:00:00 +0000\n";
    assert!(todo(&informe(lento)).contains("más de 1 hora"));
}

#[test]
fn casos_hostiles_no_provocan_panico() {
    let correos = [
        "Return-Path: <>\nSubject: =?x-raro?Q?hola?= =?utf-8?Q?=\nFrom: \"sin cerrar\n".to_owned(),
        "From: ((((<<<@@@\nReceived: (((( from [ ; ñ\nDKIM-Signature: ;;;=\n".to_owned(),
        "From: a@example.com\n  \nsin dos puntos\n: vacío\nAuthentication-Results: ;;=;\n"
            .to_owned(),
        format!("Subject: {}\n", "ñ=?".repeat(50_000)),
        format!(
            "From: a@example.com\nContent-Type: text/html\n\n{}{}",
            "<a href='".repeat(20_000),
            "&ñ<".repeat(20_000)
        ),
    ];
    let mut correos = correos.to_vec();
    correos.push(format!(
        "To: a@example.com\n\n{}",
        "https://a.example.com📍".repeat(20_000)
    ));
    correos.push(format!(
        "To: a@example.com\nX-A: {}\n",
        "QUJD/%40ab=".repeat(20_000)
    ));
    correos.push(format!(
        "To: a@example.com\nContent-Type: text/html\n\n{}",
        "<a href=\"http://a.example.org\">b.example.net</a>".repeat(5_000)
    ));
    for c in correos {
        informe(&c);
    }
    let i = informe("Return-Path: <>\nSubject: =?x-raro?Q?hola?=\n");
    assert_eq!(celda(&i, "Identidades", "Return-Path", 1), "<>");
    assert_eq!(celda(&i, "Identidades", "Return-Path", 2), "");
    assert_eq!(celda(&i, "Identidades", "From (dirección)", 1), "");
    assert!(celda(&i, "Caso", "Asunto", 1).contains("charset desconocido"));
    assert!(todo(&i).contains("Falta el header From"));
    assert!(!columna(hoja(&i, "IOCs"), 0).contains(&"email"));
}

#[test]
fn bitacora_en_orden_y_registrar() {
    let mut i = informe(COMPLETO);
    bitacora::registrar(&mut i, "Exportación CSV", "Correcta");
    let acciones = columna(hoja(&i, "Bitácora"), 1);
    assert_eq!(acciones[..2], ["Carga de archivo", "Cálculo SHA-256"]);
    assert_eq!(acciones.last(), Some(&"Exportación CSV"));
    assert!(acciones.contains(&"Aviso de análisis"));
    let sha = celda(&i, "Caso", "SHA-256", 1);
    assert_eq!(hoja(&i, "Bitácora").filas[1][4].valor, sha);
}
