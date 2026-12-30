use eml_header_forensics::{
    analisis::analizar,
    exportar::{a_csv, a_json},
    modelo::{Celda, Informe, Tabla},
};
use std::{fs, path::PathBuf};

struct Temporal(PathBuf);

impl Temporal {
    fn nueva(nombre: &str) -> Self {
        let unico = format!("eml-hf-{nombre}-{}", std::process::id());
        let ruta = std::env::temp_dir().join(unico);
        fs::create_dir_all(&ruta).expect("carpeta temporal");
        Self(ruta)
    }
}

impl Drop for Temporal {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn un_csv_por_hoja_sin_sobrescribir() {
    let dir = Temporal::nueva("csv");
    let correo = b"From: a@example.com\nSubject: =HYPERLINK(\"x\")\n";
    let informe = analizar("..\\..\\mal:nombre?.eml", correo).expect("correo");
    let primera = a_csv(&informe, &dir.0).expect("exporta");
    let segunda = a_csv(&informe, &dir.0).expect("exporta otra vez");
    assert_eq!(primera.len(), 10);
    assert_ne!(primera[0].parent(), segunda[0].parent());
    let nombres: Vec<_> = primera
        .iter()
        .filter_map(|r| r.file_name()?.to_str())
        .collect();
    assert_eq!(nombres[0], "01_Caso.csv");
    assert_eq!(nombres[2], "03_Autenticacion.csv");
    assert_eq!(nombres[9], "10_Bitacora.csv");
    let carpeta = primera[0].parent().expect("carpeta");
    assert_eq!(carpeta.parent(), Some(dir.0.as_path()));
    let base = carpeta
        .file_name()
        .and_then(|n| n.to_str())
        .expect("nombre");
    assert!(base.starts_with("mal_nombre__"), "{base}");

    let caso = fs::read(&primera[0]).expect("lee");
    assert!(caso.starts_with(b"\xEF\xBB\xBFCampo,Valor,"));
    let texto = String::from_utf8(caso).expect("utf-8");
    assert!(
        texto.contains("Asunto,\"'=HYPERLINK(\"\"x\"\")\","),
        "{texto}"
    );
}

#[test]
fn csv_escapa_formulas_y_caracteres_especiales() {
    let dir = Temporal::nueva("escape");
    let valores = ["=1", "+1", "-1", "@x", "\tx", "\rx", "a,\"b\"\nc\td"];
    let mut tabla = Tabla::nueva("Prueba", &["V"]);
    for v in valores {
        tabla.agregar(vec![Celda::auto(v)]);
    }
    let informe = Informe {
        archivo: String::new(),
        tablas: vec![tabla],
    };
    let rutas = a_csv(&informe, &dir.0).expect("exporta");
    let mut lector = csv::Reader::from_path(&rutas[0]).expect("CSV válido");
    let leidos: Vec<String> = lector
        .records()
        .map(|r| r.expect("fila")[0].to_owned())
        .collect();
    assert_eq!(
        leidos,
        ["'=1", "'+1", "'-1", "'@x", "'\tx", "'\rx", "a,\"b\"\nc\td"]
    );
}

#[test]
fn json_es_el_informe_serializado() {
    let dir = Temporal::nueva("json");
    let informe = analizar("p.eml", b"From: a@example.com\n").expect("correo");
    let ruta = dir.0.join("informe.json");
    a_json(&informe, &ruta).expect("exporta");
    let leido: serde_json::Value =
        serde_json::from_slice(&fs::read(&ruta).expect("lee")).expect("JSON");
    assert_eq!(leido, serde_json::to_value(&informe).expect("valor"));
    assert_eq!(leido["tablas"][0]["filas"][0][0]["origen"], "fijo");

    let otro = analizar("q.eml", b"From: b@example.com\n").expect("correo");
    a_json(&otro, &ruta).expect("reemplaza");
    let leido: serde_json::Value =
        serde_json::from_slice(&fs::read(&ruta).expect("lee")).expect("JSON");
    assert_eq!(leido["archivo"], "q.eml");
}
