use super::{
    MAX_FILAS, autenticacion::Autenticacion, dominio, identidades::Identidades, mime::Cuerpo,
    privacidad::Censor, recibidos::Salto, urls,
};
use crate::modelo::{Celda, Tabla};
use std::collections::{HashMap, HashSet};

const NOTA_SUPLANTADO: &str = "Texto visible de un enlace, no es su destino";
const MAX_HOSTS_NOTA: usize = 20;

pub struct Dominio {
    pub nombre: String,
    pub roles: Vec<&'static str>,
    pub hosts: Vec<Host>,
    pub excluido: bool,
}

pub struct Host {
    pub nombre: String,
    pub contexto: String,
    pub fuente: &'static str,
    pub real: bool,
}

#[derive(Default)]
struct Registro {
    lista: Vec<Dominio>,
    dominios: HashMap<String, usize>,
    hosts: HashMap<String, (usize, usize)>,
}

impl Registro {
    fn anotar(&mut self, nombre: &str, rol: &'static str, contexto: &str, fuente: &'static str) {
        if let Some((d, h)) = self.host(nombre, contexto, fuente) {
            if !self.lista[d].roles.contains(&rol) {
                self.lista[d].roles.push(rol);
            }
            self.lista[d].hosts[h].real = true;
        }
    }

    fn host(
        &mut self,
        nombre: &str,
        contexto: &str,
        fuente: &'static str,
    ) -> Option<(usize, usize)> {
        let nombre = dominio::normalizar(nombre)?;
        if let Some(posicion) = self.hosts.get(&nombre) {
            return Some(*posicion);
        }
        let registrable = dominio::organizacional(&nombre).to_owned();
        if self.lista.len() > MAX_FILAS && !self.dominios.contains_key(&registrable) {
            return None;
        }
        let d = *self.dominios.entry(registrable.clone()).or_insert_with(|| {
            self.lista.push(Dominio {
                nombre: registrable,
                roles: Vec::new(),
                hosts: Vec::new(),
                excluido: false,
            });
            self.lista.len() - 1
        });
        let posicion = (d, self.lista[d].hosts.len());
        self.lista[d].hosts.push(Host {
            nombre: nombre.clone(),
            contexto: contexto.to_owned(),
            fuente,
            real: false,
        });
        self.hosts.insert(nombre, posicion);
        Some(posicion)
    }
}

const ROLES: &[(&str, &str, &str)] = &[
    ("From (dirección)", "From", "From"),
    ("Sender", "Return-Path / Sender", "Sender"),
    ("Return-Path", "Return-Path / Sender", "Return-Path"),
    ("Reply-To", "Reply-To", "Reply-To"),
    ("Message-ID", "Message-ID", "Message-ID"),
    ("List-Unsubscribe", "List-Unsubscribe", "List-Unsubscribe"),
];

pub fn reunir(
    identidades: &Identidades,
    auth: &Autenticacion,
    saltos: &[Salto],
    cuerpo: &Cuerpo,
) -> Vec<Dominio> {
    let mut r = Registro::default();
    for (campo, rol, contexto) in ROLES {
        for d in identidades.de(campo).into_iter().flat_map(|i| &i.dominios) {
            r.anotar(d, rol, contexto, "Header");
        }
    }
    for firma in &auth.firmas {
        r.anotar(&firma.dominio, "DKIM d=", "DKIM-Signature", "Header");
    }
    for (i, salto) in saltos.iter().enumerate() {
        let helo = salto.from.split_whitespace().next().unwrap_or("");
        r.anotar(
            helo,
            "HELO / PTR",
            &format!("Received salto {}", i + 1),
            "Header",
        );
    }
    for enlace in &cuerpo.contenido.enlaces {
        if let Some(host) = urls::host(&enlace.url) {
            let (contexto, fuente) = origen(enlace.adjunto);
            r.anotar(&host, "Enlace en el cuerpo", &contexto, fuente);
        }
    }
    for (nombre, adjunto) in &cuerpo.contenido.suplantados {
        let (contexto, fuente) = origen(*adjunto);
        r.host(nombre, &contexto, fuente);
    }
    marcar_suplantados(&mut r.lista, cuerpo);
    r.lista
}

fn marcar_suplantados(lista: &mut [Dominio], cuerpo: &Cuerpo) {
    let suplantados: HashSet<&str> = cuerpo
        .contenido
        .suplantados
        .iter()
        .map(|(d, _)| dominio::organizacional(d))
        .collect();
    for d in lista {
        d.excluido = suplantados.contains(d.nombre.as_str())
            && !cuerpo.contenido.destinos.contains(&d.nombre)
            && !d.hosts.iter().any(|h| h.fuente == "Header");
    }
}

pub fn origen(adjunto: Option<usize>) -> (String, &'static str) {
    match adjunto {
        Some(n) => (format!("Adjunto {n}"), "Adjunto"),
        None => ("Enlace en el cuerpo".to_owned(), "Cuerpo"),
    }
}

pub fn tabla(dominios: &[Dominio], censor: &Censor) -> Tabla {
    let mut tabla = Tabla::nueva(
        "Dominios",
        &[
            "Dominio (defangeado)",
            "Rol en el correo",
            "Creado (RDAP)",
            "Consultado (UTC)",
            "Edad (días)",
            "Registrador",
            "NS",
            "MX",
            "SPF / DMARC publicados",
            "¿Imita una marca?",
            "Notas",
        ],
    );
    for d in dominios {
        let roles = match d.roles.is_empty() {
            true => "Enlace en el cuerpo".to_owned(),
            false => d.roles.join("; "),
        };
        let mut fila = vec![Celda::auto(censor.limpiar(&d.nombre)), Celda::auto(roles)];
        fila.extend(std::iter::repeat_with(Celda::online).take(7));
        fila.extend([
            Celda::analista(),
            Celda::sugerido(censor.limpiar(&notas(d))),
        ]);
        tabla.agregar(fila);
    }
    tabla
}

fn notas(d: &Dominio) -> String {
    let mut notas = Vec::new();
    if d.excluido {
        notas.push(NOTA_SUPLANTADO.to_owned());
    }
    if d.hosts.iter().any(|h| h.nombre != d.nombre) {
        let hosts: Vec<&str> = d
            .hosts
            .iter()
            .take(MAX_HOSTS_NOTA)
            .map(|h| h.nombre.as_str())
            .collect();
        notas.push(format!("Hosts vistos: {}", hosts.join("; ")));
    }
    notas.join(". ")
}
