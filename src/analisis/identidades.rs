use super::{
    Aviso, direcciones, dominio, headers::Cabeceras, privacidad::Censor, recibidos::Salto, rfc2047,
    urls,
};
use crate::modelo::{Celda, Tabla};

const COLUMNAS: &[&str] = &[
    "Campo",
    "Valor (defangeado)",
    "Dominio",
    "¿Mismo dominio que el From?",
    "Por qué importa",
    "Observación",
];

pub struct Identidad {
    pub campo: &'static str,
    por_que: &'static str,
    pub valor: String,
    pub direcciones: Vec<String>,
    pub dominios: Vec<String>,
}

pub struct Identidades(pub Vec<Identidad>);

impl Identidades {
    pub fn de(&self, campo: &str) -> Option<&Identidad> {
        self.0.iter().find(|i| i.campo == campo)
    }

    pub fn dominio_from(&self) -> Option<&str> {
        self.de(FROM)?.dominios.first().map(String::as_str)
    }
}

pub const FROM: &str = "From (dirección)";

pub fn leer(c: &Cabeceras, saltos: &[Salto], avisos: &mut Vec<Aviso>) -> Identidades {
    anotar_charsets(c, avisos);
    let from = direcciones::lista(c.primero("from").unwrap_or(""));
    let nombres: Vec<&str> = from
        .iter()
        .map(|d| d.nombre.as_str())
        .filter(|n| !n.is_empty())
        .collect();
    let envelope: Vec<&str> = saltos
        .iter()
        .filter_map(|s| s.envelope_from.as_deref())
        .collect();

    Identidades(vec![
        texto_libre(
            "From (nombre visible)",
            "Lo que ve la víctima. Se falsifica fácil",
            nombres.join("; "),
        ),
        de_direcciones(FROM, "Es el dominio que protege DMARC", c.primero("from")),
        de_direcciones(
            "Sender",
            "Quién envía en nombre del From",
            c.primero("sender"),
        ),
        de_direcciones(
            "Reply-To",
            "A dónde llegan las respuestas. Si difiere del From, es señal de alerta",
            c.primero("reply-to"),
        ),
        return_path(c.primero("return-path")),
        de_direcciones(
            "envelope-from (en un Received)",
            "Remitente real dentro de la plataforma de envío",
            (!envelope.is_empty())
                .then(|| envelope.join(", "))
                .as_deref(),
        ),
        message_id(c.primero("message-id")),
        list_unsubscribe(c.primero("list-unsubscribe")),
        texto_libre(
            "X-Mailer / User-Agent",
            "Software que generó el correo",
            mailer(c),
        ),
        texto_libre(
            "Otros X- headers",
            "Pistas del proveedor de envío (ESP)",
            otros_x(c),
        ),
        de_destinatarios("To", "A quién se dirigió", c),
        de_destinatarios(
            "Delivered-To",
            "Buzón final. Sanitizar antes de publicar",
            c,
        ),
    ])
}

fn anotar_charsets(c: &Cabeceras, avisos: &mut Vec<Aviso>) {
    let mut vistos: Vec<String> = c
        .iter()
        .flat_map(|h| rfc2047::decodificar(&h.valor).charsets_desconocidos)
        .collect();
    vistos.sort();
    vistos.dedup();
    for charset in vistos.into_iter().take(10) {
        avisos.push(Aviso::nuevo(format!("Charset desconocido: {charset}")));
    }
}

fn identidad(campo: &'static str, por_que: &'static str, valor: String) -> Identidad {
    Identidad {
        campo,
        por_que,
        valor,
        direcciones: Vec::new(),
        dominios: Vec::new(),
    }
}

fn texto_libre(campo: &'static str, por_que: &'static str, valor: String) -> Identidad {
    let mut i = identidad(campo, por_que, valor);
    if campo == "From (nombre visible)" {
        i.dominios = i
            .valor
            .split_whitespace()
            .filter(|w| w.contains('@'))
            .filter_map(dominio::de_direccion)
            .take(1)
            .collect();
    }
    i
}

fn con_direcciones(campo: &'static str, por_que: &'static str, dirs: Vec<String>) -> Identidad {
    let mut i = identidad(campo, por_que, unir(&dirs));
    i.dominios = dirs
        .iter()
        .filter_map(|d| dominio::de_direccion(d))
        .take(50)
        .collect();
    i.dominios.dedup();
    i.direcciones = dirs;
    i
}

fn unir(valores: &[String]) -> String {
    valores.join("; ")
}

fn solo_direcciones(valor: &str) -> impl Iterator<Item = String> {
    direcciones::lista(valor)
        .into_iter()
        .map(|d| d.direccion)
        .filter(|d| !d.is_empty())
}

fn de_direcciones(campo: &'static str, por_que: &'static str, valor: Option<&str>) -> Identidad {
    let dirs = solo_direcciones(valor.unwrap_or("")).collect();
    con_direcciones(campo, por_que, dirs)
}

fn de_destinatarios(campo: &'static str, por_que: &'static str, c: &Cabeceras) -> Identidad {
    let dirs = c
        .todos(&campo.to_ascii_lowercase())
        .flat_map(solo_direcciones)
        .collect();
    con_direcciones(campo, por_que, dirs)
}

fn return_path(valor: Option<&str>) -> Identidad {
    let mut i = de_direcciones(
        "Return-Path",
        "Dirección del sobre (MAIL FROM). La que evalúa SPF",
        valor,
    );
    if valor.is_some_and(|v| v.trim() == "<>") {
        i.valor = "<>".to_owned();
    }
    i
}

fn message_id(valor: Option<&str>) -> Identidad {
    let valor = valor.unwrap_or("").trim();
    let mut i = identidad(
        "Message-ID",
        "Su dominio suele revelar el sistema que generó el correo",
        valor.to_owned(),
    );
    if let Some((_, cola)) = valor.rsplit_once('@') {
        i.dominios = dominio::normalizar(cola).into_iter().collect();
    }
    i
}

fn list_unsubscribe(valor: Option<&str>) -> Identidad {
    let valor = valor.unwrap_or("");
    let mut i = identidad(
        "List-Unsubscribe",
        "Dominio del enlace de baja. No lo abras",
        valor.to_owned(),
    );
    for enlace in valor.split(['<', '>', ',']).map(str::trim).take(100) {
        if let Some(correo) = enlace.strip_prefix("mailto:") {
            let correo = correo.split('?').next().unwrap_or(correo).to_owned();
            i.dominios.extend(dominio::de_direccion(&correo));
            i.direcciones.push(correo);
        } else if let Some(host) = urls::host(enlace) {
            i.dominios.extend(dominio::normalizar(&host));
        }
    }
    i.dominios.dedup();
    i
}

fn mailer(c: &Cabeceras) -> String {
    let valores: Vec<String> = ["x-mailer", "user-agent"]
        .into_iter()
        .filter_map(|n| c.texto(n))
        .collect();
    unir(&valores)
}

fn otros_x(c: &Cabeceras) -> String {
    let mut salida = String::new();
    let otros = c.iter().filter(|h| {
        let n = h.nombre.to_ascii_lowercase();
        n.starts_with("x-") && n != "x-mailer"
    });
    for h in otros {
        if !salida.is_empty() {
            salida.push_str("; ");
        }
        let valor = rfc2047::decodificar(&h.valor).texto;
        salida.push_str(&format!("{}: {valor}", h.nombre));
    }
    salida
}

pub fn tabla(identidades: &Identidades, censor: &Censor) -> Tabla {
    let mut tabla = Tabla::nueva("Identidades", COLUMNAS);
    let from = identidades.dominio_from();
    for i in &identidades.0 {
        let dominio = i.dominios.first().map(String::as_str);
        let distinto = i
            .dominios
            .iter()
            .map(String::as_str)
            .find(|d| from.is_some_and(|f| !dominio::alineados(d, f)));
        let visible = distinto.or(dominio);
        tabla.agregar(vec![
            Celda::fijo(i.campo),
            Celda::auto(censor.limpiar(&i.valor)),
            Celda::auto(censor.limpiar(visible.unwrap_or(""))),
            Celda::sugerido(dominio::comparar(visible, from)),
            Celda::fijo(i.por_que),
            Celda::analista(),
        ]);
    }
    tabla
}
