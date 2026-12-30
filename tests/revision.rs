use eml_header_forensics::{
    analisis::analizar,
    exportar::a_csv,
    modelo::{Celda, Informe, Origen, Tabla},
};

fn informe(correo: &str) -> Informe {
    analizar("p.eml", correo.as_bytes()).expect("correo válido")
}

fn hoja<'a>(i: &'a Informe, nombre: &str) -> &'a Tabla {
    i.tablas.iter().find(|t| t.nombre == nombre).expect("hoja")
}

fn columna<'a>(i: &'a Informe, nombre: &str, n: usize) -> Vec<&'a str> {
    let filas = hoja(i, nombre).filas.iter();
    filas.map(|f| f[n].valor.as_str()).collect()
}

fn todo(i: &Informe) -> String {
    let celdas = i.tablas.iter().flat_map(|t| t.filas.iter().flatten());
    celdas
        .map(|c| c.valor.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn html(cuerpo: &str) -> Informe {
    informe(&format!(
        "From: a@example.com\nContent-Type: text/html\n\n{cuerpo}\n"
    ))
}

fn ip_del_salto(received: &str) -> String {
    let i = informe(&format!(
        "From: a@example.com\nReceived: {received} by mx.example.net; 5 Jan 2026 10:00:00 +0000\n"
    ));
    columna(&i, "Ruta", 3)[0].to_owned()
}

#[test]
fn p1_la_ip_es_la_que_anota_el_receptor() {
    for received in [
        "from [192.0.2.5] (port=4411 helo=[198.51.100.99])",
        "from unknown (HELO [198.51.100.99]) (192.0.2.5)",
        "from unknown (HELO x) (198.51.100.99)) (usuario@192.0.2.5)",
        "from [198.51.100.99] (unknown [192.0.2.5])",
        "from mail.example.org ([192.0.2.5]:4411 helo=[198.51.100.99] ident=[203.0.113.1])",
        "from mail.example.org (helo=[198.51.100.99]) (192.0.2.5)",
    ] {
        assert_eq!(ip_del_salto(received), "192[.]0[.]2[.]5", "{received}");
    }
}

#[test]
fn p2_muchos_comentarios_helo_en_tiempo_lineal() {
    let inicio = std::time::Instant::now();
    let i = informe(&format!(
        "Received: from x {}; 5 Jan 2026 10:00:00 +0000\n",
        "(helo)".repeat(80_000)
    ));
    assert_eq!(columna(&i, "Ruta", 2), ["x (helo)"]);
    assert!(inicio.elapsed().as_secs() < 5, "{:?}", inicio.elapsed());
}

#[test]
fn p3_html_que_intenta_no_ser_detectado() {
    let destino = "http://malo.example.org/x";
    let casos = [
        format!("precio 5 < 6 <a href=\"{destino}\">www.example.com</a>"),
        format!("<!--><a href=\"{destino}\">www.example.com</a>"),
        format!("<a/href=\"{destino}\">www.example.com</a>"),
        "<a href=\"x\">www.example.com</a><base href=\"http://malo.example.org/\">".to_owned(),
        "<a href=\"//malo.example.org/x\">www.example.com</a>".to_owned(),
        "<a href=\"http&colon;&sol;&sol;malo&period;example&period;org/x\">www.example.com</a>"
            .to_owned(),
        "<a href=\"&#104&#x74;tp&#58;//malo.example.org/x\">www.example.com</a>".to_owned(),
        "<a href=\"  ht\ttp:\n//malo.exa\r\nmple.org/x\">www.example.com</a>".to_owned(),
        "<a href=\"http:\\\\malo.example.org\\@example.com\">www.example.com</a>".to_owned(),
        "<a href=\"HTTP:malo.example.org/x\">www.example.com</a>".to_owned(),
        format!("<title><!--</title><a href=\"{destino}\">www.example.com</a>"),
        format!("<a title=\">\" href=\"{destino}\">www.exa<b></b>mple&shy;.com</a>"),
        format!("<a href={destino}>{}www.example.com</a>", " ".repeat(5_000)),
        format!(
            "{}<a href=\"{destino}\">www.example.com</a>",
            (0..1_500)
                .map(|n| format!("<a href=\"http://example.net/{n}\">x</a>"))
                .collect::<String>()
        ),
    ];
    for caso in casos {
        let i = html(&caso);
        let hallazgos = columna(&i, "Hallazgos", 1).join("\n");
        assert!(
            hallazgos.contains("muestra www[.]example[.]com pero apunta a malo[.]example[.]org"),
            "{caso:.200} => {hallazgos}"
        );
    }
    let i = html(&format!(
        "<!-- <a href=\"{destino}\">www.example.com</a> -->"
    ));
    assert!(hoja(&i, "Hallazgos").filas.is_empty());
}

const FALSO_AR: &str = "Authentication-Results: mx.atacante.example.org; spf=pass \
    smtp.mailfrom=a@example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com\n";

#[test]
fn p4_authentication_results_del_remitente_no_cuenta() {
    let i = informe(&format!(
        "Received: from x.example.org ([192.0.2.9]) by mx.example.net; 5 Jan 2026 10:00:00 +0000\n\
         {FALSO_AR}From: a@example.com\n"
    ));
    assert_eq!(columna(&i, "Autenticación", 1), [""; 5]);
    let hallazgos = columna(&i, "Hallazgos", 1).join("\n");
    assert!(
        hallazgos.contains("authserv-id: mx[.]atacante[.]example[.]org"),
        "{hallazgos}"
    );
    assert_eq!(columna(&i, "Hallazgos", 3), ["Hipótesis"]);
    let bitacora = columna(&i, "Bitácora", 3).join("\n");
    assert!(bitacora.contains("no verificable"), "{bitacora}");
}

#[test]
fn p4_gmail_con_el_ar_bajo_el_received() {
    let i = informe(
        "Delivered-To: x@example.net\n\
         Received: by 2001:db8::1 with SMTP id a; 5 Jan 2026 10:00:02 +0000\n\
         X-Received: by 2001:db8::2 with SMTP id b; 5 Jan 2026 10:00:02 +0000\n\
         ARC-Seal: i=1; cv=none; d=google.com\n\
         Return-Path: <a@example.com>\n\
         Received: from mail.example.com (mail.example.com. [192.0.2.7])\n\
         \x20by mx.google.com with ESMTPS id c; 5 Jan 2026 10:00:01 +0000\n\
         Received-SPF: pass client-ip=192.0.2.7;\n\
         Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=a@example.com;\n\
         \x20dkim=pass header.d=example.com; dmarc=pass header.from=example.com\n\
         Received: from interno.example.com ([192.0.2.8]) by mail.example.com; 5 Jan 2026 10:00:00 +0000\n\
         Authentication-Results: mx.google.com; spf=fail; dmarc=fail\n\
         From: a@example.com\n",
    );
    let resultados = columna(&i, "Autenticación", 1);
    assert_eq!((resultados[0], resultados[3]), ("pass", "pass"));
}

#[test]
fn p4_microsoft_con_el_ar_entre_received() {
    let i = informe(
        "Received: from A.namprd00.prod.outlook.com (2001:db8::a) by B.namprd00.prod.outlook.com; 5 Jan 2026 10:00:03 +0000\n\
         Received: from C.namprd00.prod.outlook.com (2001:db8::c) by A.namprd00.prod.outlook.com; 5 Jan 2026 10:00:02 +0000\n\
         Authentication-Results: spf=pass (sender IP is 192.0.2.7) smtp.mailfrom=example.com;\n\
         \x20dkim=pass header.d=example.com; dmarc=pass action=none header.from=example.com\n\
         Received: from mail.example.com (192.0.2.7) by D.mail.protection.outlook.com (10.0.0.1); 5 Jan 2026 10:00:01 +0000\n\
         Authentication-Results: atacante.example.org; spf=fail; dmarc=fail\n\
         From: a@example.com\n",
    );
    let resultados = columna(&i, "Autenticación", 1);
    assert_eq!((resultados[0], resultados[3]), ("pass", "pass"));
}

fn exportado(valores: &[&str]) -> Vec<String> {
    let mut tabla = Tabla::nueva("Prueba", &["V"]);
    for v in valores {
        tabla.agregar(vec![Celda::auto(*v)]);
    }
    let dir = std::env::temp_dir().join(format!("eml-rev-{}", std::process::id()));
    let informe = Informe {
        archivo: "f".to_owned(),
        tablas: vec![tabla],
    };
    let rutas = a_csv(&informe, &dir).expect("exporta");
    let mut lector = csv::Reader::from_path(&rutas[0]).expect("CSV");
    let leidos = lector
        .records()
        .map(|r| r.expect("fila")[0].to_owned())
        .collect();
    std::fs::remove_dir_all(dir).expect("borra");
    leidos
}

#[test]
fn p5_formulas_escondidas() {
    let entradas = [
        "  =1",
        "\u{200B}\u{FEFF}@x",
        "\u{A0}+1",
        "informe;=1+1;x",
        "a; \u{200B}-2",
        "a\t=1",
        "a\n@b",
        "a;\"=1\"",
        "＝1",
    ];
    let esperado = [
        "'  =1",
        "'\u{200B}\u{FEFF}@x",
        "'\u{A0}+1",
        "informe;'=1+1;x",
        "a;' \u{200B}-2",
        "a\t'=1",
        "a\n'@b",
        "a;'\"=1\"",
        "'＝1",
    ];
    assert_eq!(exportado(&entradas), esperado);
    let normales = [
        "From; Reply-To",
        "10:20:30",
        "2026-01-05T10:00:00Z",
        "d=example[.]com; s=x",
        "a - b = c",
        "Ej.: Gmail > Mostrar original > Descargar original",
    ];
    assert_eq!(exportado(&normales), normales);
    assert_eq!(exportado(&["+04:11:02"]), ["'+04:11:02"]);
}

#[test]
fn p6_dmarc_alineado_exige_pass_y_mira_todas_las_firmas() {
    let alineado = |correo: &str| columna(&informe(correo), "Autenticación", 5)[3].to_owned();
    assert_eq!(
        alineado(
            "From: a@example.com\nAuthentication-Results: mx.example.net; spf=pass \
             smtp.mailfrom=b@example.org; dkim=fail header.d=example.com; dmarc=fail\n\
             DKIM-Signature: d=example.com; s=x; b=A\n"
        ),
        "No"
    );
    assert_eq!(
        alineado(
            "From: a@example.com\nAuthentication-Results: mx.example.net; dkim=pass header.s=c; \
             dmarc=pass\nDKIM-Signature: d=example.org; s=a; b=A\n\
             DKIM-Signature: d=example.net; s=b; b=B\n\
             DKIM-Signature: d=example.com; s=c; b=C\n"
        ),
        "Sí"
    );
}

#[test]
fn p7_celdas_y_filas_con_tope() {
    let largo = "ñ".repeat(20_000);
    let mut correo = format!("To: victima@example.net\nSubject: {largo}\n");
    for _ in 0..1_500 {
        correo += "Received: by a; 5 Jan 2026 10:00:00 +0000\n";
    }
    let ips: String = (0..1_200)
        .map(|n| format!("http://h{n}.example.org/ "))
        .collect();
    correo += &format!("\n{ips}\n");
    let i = informe(&correo);
    for t in &i.tablas {
        assert!(t.filas.len() <= 1_000, "{}: {}", t.nombre, t.filas.len());
        for c in t.filas.iter().flatten() {
            assert!(c.valor.len() <= 8 * 1024, "{}: {}", t.nombre, c.valor.len());
        }
    }
    assert!(todo(&i).contains("ñ… [recortado]"));
    let bitacora = columna(&i, "Bitácora", 3).join("\n");
    assert!(bitacora.contains("Hoja Ruta: solo se muestran 1000 filas"));
    assert!(bitacora.contains("Hoja IOCs"), "{bitacora}");
}

#[test]
fn p7_el_recorte_nunca_deja_media_direccion() {
    for relleno in 8_150..8_200 {
        for base in [relleno, relleno + 24_576] {
            let i = informe(&format!(
                "To: victima@example.net\nSubject: {} victima@example.net fin\n",
                "a".repeat(base)
            ));
            assert!(!todo(&i).contains("victima"), "relleno {base}");
        }
    }
    let i = informe(&format!(
        "To: victima@example.net\nSubject: http://a.example.org/?{} victima@example.net\n",
        "q".repeat(32_740)
    ));
    assert!(!todo(&i).contains("victim"));
}

#[test]
fn p7_un_header_enorme_no_oculta_los_adjuntos() {
    let i = informe(&format!(
        "From: a@example.com\nX-Relleno: {}\nContent-Type: text/html\n\n\
         <a href=\"http://malo.example.org/\">www.example.com</a>\n",
        "a".repeat(2_000_000)
    ));
    assert_eq!(hoja(&i, "Hallazgos").filas.len(), 1);
}

#[test]
fn p10_dominio_suplantado_tambien_en_texto_plano() {
    let i = informe(
        "From: a@example.org\nContent-Type: multipart/alternative; boundary=z\n\n\
         --z\nContent-Type: text/plain\n\nEntra en https://www.banco.example.com/x o ayuda@banco.example.com\n\
         --z\nContent-Type: text/html\n\n<a href=\"http://malo.example.net/\">https://www.banco.example.com/x</a>\n--z--\n",
    );
    let iocs = columna(&i, "IOCs", 1).join("\n");
    assert!(!iocs.contains("banco"), "{iocs}");
    assert!(iocs.contains("malo[.]example[.]net"));
    assert!(todo(&i).contains("Texto visible de un enlace, no es su destino"));
    let i = html(
        "<a href=\"http://malo.example.net/\">www.banco.example.com</a>\
         <a href=\"http://www.banco.example.com/\">web</a>",
    );
    assert!(columna(&i, "IOCs", 1).join("\n").contains("banco"));
}

#[test]
fn p11_caso_y_bitacora_tambien_van_enmascarados_y_defangeados() {
    let i = informe(
        "Delivered-To: victima.prueba@example.net\n\
         To: victima.prueba@example.net\n\
         Subject: =?victima.prueba@example.net?Q?x?= http://a.example.org/?t=1\n\
         Date: ayer victima.prueba@example.net www.example.com\n\
         Authentication-Results: victima.prueba.example.org; spf=pass\n\
         Received: from a ([192.0.2.1]) by b.example.net; hoy victima.prueba@example.net\n",
    );
    for nombre in ["Caso", "Bitácora"] {
        for (n, fila) in hoja(&i, nombre).filas.iter().enumerate() {
            for (col, c) in fila.iter().enumerate() {
                let propio = match nombre {
                    "Caso" => ["Nombre del archivo"].contains(&fila[0].valor.as_str()),
                    _ => col != 3,
                };
                if propio || c.origen == Origen::Fijo {
                    continue;
                }
                let resto = c.valor.replace("[.]", "").replace("[@]", "");
                assert!(!resto.contains(['.', '@']), "{nombre} {n}: {}", c.valor);
                assert!(!c.valor.contains("victima.prueba@"), "{}", c.valor);
                assert!(!c.valor.contains("http"), "{}", c.valor);
            }
        }
    }
    assert!(columna(&i, "Bitácora", 3).len() > 4);
}
