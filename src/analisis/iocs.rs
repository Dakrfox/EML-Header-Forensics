use super::{
    MAX_FILAS, defang, dominio, dominios,
    identidades::Identidades,
    ips::{self, Ip},
    mime::Cuerpo,
    privacidad::Censor,
    urls,
};
use crate::modelo::{Celda, Tabla};
use std::collections::HashSet;

struct Iocs<'a> {
    tabla: Tabla,
    vistos: HashSet<(&'static str, String)>,
    censor: &'a Censor,
    excluidos: HashSet<&'a str>,
}

impl Iocs<'_> {
    fn lleno(&self) -> bool {
        self.tabla.filas.len() > MAX_FILAS
    }

    fn excluido(&self, host: Option<String>) -> bool {
        host.is_some_and(|h| self.excluidos.contains(dominio::organizacional(&h)))
    }

    fn agregar(&mut self, tipo: &'static str, valor: String, contexto: &str, fuente: &str) {
        if self.lleno() || valor.is_empty() || !self.vistos.insert((tipo, valor.clone())) {
            return;
        }
        self.tabla.agregar(vec![
            Celda::auto(tipo),
            Celda::auto(valor),
            Celda::auto(contexto),
            Celda::auto(fuente),
            Celda::analista(),
            Celda::analista(),
        ]);
    }

    fn correo(&mut self, direccion: &str, contexto: &str, fuente: &str) {
        if !self.lleno()
            && dominio::de_direccion(direccion).is_some()
            && !self.censor.es_destinatario(direccion)
        {
            let valor = self.censor.limpiar(&direccion.to_lowercase());
            self.agregar("email", valor, contexto, fuente);
        }
    }
}

const CAMPOS_CON_CORREO: &[(&str, &str)] = &[
    ("From (dirección)", "From"),
    ("Sender", "Sender"),
    ("Reply-To", "Reply-To"),
    ("Return-Path", "Return-Path"),
    ("envelope-from (en un Received)", "envelope-from"),
    ("List-Unsubscribe", "List-Unsubscribe"),
];

pub fn tabla<'a>(
    ips: &[Ip],
    lista_dominios: &'a [dominios::Dominio],
    identidades: &Identidades,
    cuerpo: &Cuerpo,
    censor: &'a Censor,
) -> Tabla {
    let mut iocs = Iocs {
        tabla: Tabla::nueva(
            "IOCs",
            &[
                "Tipo",
                "Valor (defangeado)",
                "Contexto",
                "Fuente",
                "Confianza",
                "¿Publicable?",
            ],
        ),
        vistos: HashSet::new(),
        censor,
        excluidos: lista_dominios
            .iter()
            .filter(|d| d.excluido)
            .map(|d| d.nombre.as_str())
            .collect(),
    };
    for ip in ips.iter().filter(|i| !ips::no_publica(i.ip)) {
        iocs.agregar("ip", defang::defang_ip(&ip.ip), &ip.contexto, "Header");
    }
    for h in lista_dominios.iter().flat_map(|d| &d.hosts) {
        if h.real && !iocs.excluido(Some(h.nombre.clone())) && !iocs.lleno() {
            iocs.agregar("domain", censor.limpiar(&h.nombre), &h.contexto, h.fuente);
        }
    }
    for (campo, contexto) in CAMPOS_CON_CORREO {
        for direccion in identidades
            .de(campo)
            .into_iter()
            .flat_map(|i| &i.direcciones)
        {
            iocs.correo(direccion, contexto, "Header");
        }
    }
    for enlace in &cuerpo.contenido.enlaces {
        let (contexto, fuente) = dominios::origen(enlace.adjunto);
        if !iocs.excluido(urls::host(&enlace.url)) && !iocs.lleno() {
            iocs.agregar("url", censor.limpiar(&enlace.url), &contexto, fuente);
        }
    }
    for (correo, adjunto) in &cuerpo.contenido.correos {
        let (contexto, fuente) = match adjunto {
            Some(_) => dominios::origen(*adjunto),
            None => ("Cuerpo".to_owned(), "Cuerpo"),
        };
        if !iocs.excluido(dominio::de_direccion(correo)) {
            iocs.correo(correo, &contexto, fuente);
        }
    }
    for (i, a) in cuerpo.adjuntos.iter().enumerate() {
        let contexto = format!("Adjunto {}", i + 1);
        iocs.agregar("filename", censor.limpiar(&a.nombre), &contexto, "Adjunto");
        for (tipo, valor) in [("md5", &a.md5), ("sha1", &a.sha1), ("sha256", &a.sha256)] {
            iocs.agregar(tipo, valor.clone(), &contexto, "Adjunto");
        }
    }
    iocs.tabla
}
