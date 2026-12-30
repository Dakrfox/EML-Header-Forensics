use super::{Aviso, dominio, headers::Cabeceras, ips, privacidad::Censor, recibidos::Salto};
use crate::modelo::{Celda, Tabla};
use std::collections::HashMap;

const COLUMNAS: &[&str] = &[
    "Mecanismo",
    "Resultado del receptor",
    "Mi verificación",
    "Dominio evaluado",
    "Identidad usada",
    "¿Alineado con From?",
    "Registro DNS que lo respalda",
    "Notas",
];

#[derive(Default, Clone)]
struct Resultado {
    metodo: String,
    resultado: String,
    props: HashMap<String, String>,
}

impl Resultado {
    fn prop(&self, nombre: &str) -> &str {
        self.props.get(nombre).map_or("", String::as_str)
    }
}

#[derive(Default, Clone)]
pub struct Firma {
    pub dominio: String,
    selector: String,
    identidad: String,
    b: String,
}

pub struct Autenticacion<'a> {
    pub superior: Option<&'a str>,
    pub no_verificable: Option<String>,
    resultados: Vec<Resultado>,
    pub firmas: Vec<Firma>,
    arc_cv: String,
    arc_dominio: String,
    arc_identidad: String,
}

pub struct Fila {
    pub mecanismo: &'static str,
    pub resultado: String,
    pub dominio: String,
    identidad: String,
    alineado: &'static str,
}

pub fn leer<'a>(
    cabeceras: &'a Cabeceras,
    saltos: &[Salto],
    avisos: &mut Vec<Aviso>,
) -> Autenticacion<'a> {
    let superior = fiable(cabeceras, saltos);
    let cuantos = cabeceras.todos("authentication-results").count();
    if cuantos > 1 {
        avisos.push(Aviso::nuevo(format!(
            "Hay {cuantos} Authentication-Results: solo se usa el del receptor"
        )));
    }
    let no_verificable = match superior {
        Some(_) => None,
        None => cabeceras
            .primero("authentication-results")
            .map(|v| authserv(v).unwrap_or_else(|| "sin authserv-id".to_owned())),
    };
    if let Some(id) = &no_verificable {
        avisos.push(Aviso::nuevo(format!(
            "Authentication-Results no verificable (authserv-id: {id}): no se usa"
        )));
    }
    let firmas: Vec<Firma> = cabeceras.todos("dkim-signature").map(leer_firma).collect();
    if firmas.len() > 2 {
        avisos.push(Aviso::nuevo(format!(
            "Hay {} firmas DKIM: se muestran las 2 primeras",
            firmas.len()
        )));
    }
    let sello = cabeceras
        .todos("arc-seal")
        .map(etiquetas)
        .max_by_key(|t| t.get("i").and_then(|i| i.parse::<u32>().ok()))
        .unwrap_or_default();
    let arc_identidad = [
        sello.get("cv").map(|cv| format!("cv={cv}")),
        cabeceras
            .primero("arc-authentication-results")
            .map(str::to_owned),
    ];
    Autenticacion {
        resultados: superior.map(leer_resultados).unwrap_or_default(),
        superior,
        no_verificable,
        firmas,
        arc_cv: sello
            .get("cv")
            .map(|v| v.to_ascii_lowercase())
            .unwrap_or_default(),
        arc_dominio: sello.get("d").cloned().unwrap_or_default(),
        arc_identidad: arc_identidad
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("; "),
    }
}

fn fiable<'a>(c: &'a Cabeceras, saltos: &[Salto]) -> Option<&'a str> {
    let recibidos = || {
        c.posiciones("received")
            .map(|(posicion, _)| posicion)
            .zip(saltos.iter().rev())
    };
    let entrega = recibidos()
        .find(|(_, s)| viene_de_fuera(s))
        .or_else(|| recibidos().next());
    c.posiciones("authentication-results")
        .find(|(posicion, valor)| match entrega {
            None => true,
            Some((limite, salto)) => {
                *posicion < limite
                    || authserv(valor).is_some_and(|id| id.eq_ignore_ascii_case(host(&salto.by)))
            }
        })
        .map(|(_, valor)| valor)
}

fn viene_de_fuera(salto: &Salto) -> bool {
    let publica = salto.ip.is_some_and(|ip| !ips::no_publica(ip));
    let microsoft = |h: &str| host(h).to_ascii_lowercase().ends_with(".outlook.com");
    let interno =
        salto.ip.is_some_and(|ip| ip.is_ipv6()) && microsoft(&salto.from) && microsoft(&salto.by);
    publica && !interno
}

fn host(campo: &str) -> &str {
    let primera = campo.split_whitespace().next().unwrap_or("");
    primera.trim_end_matches('.')
}

fn authserv(valor: &str) -> Option<String> {
    let inicio = valor.split(';').next()?;
    let id = inicio.split(['(', ' ', '\t']).find(|w| !w.is_empty())?;
    (!id.contains('=')).then(|| id.trim_end_matches('.').to_owned())
}

fn segmentos(valor: &str) -> Vec<String> {
    let mut salida = vec![String::new()];
    let (mut nivel, mut comillas, mut escape) = (0u32, false, false);
    for c in valor.chars() {
        if escape {
            escape = false;
        } else if c == '\\' {
            escape = true;
        } else if c == '"' && nivel == 0 {
            comillas = !comillas;
            continue;
        } else if !comillas {
            match c {
                '(' => {
                    nivel += 1;
                    continue;
                }
                ')' if nivel > 0 => {
                    nivel -= 1;
                    continue;
                }
                ';' if nivel == 0 => {
                    salida.push(String::new());
                    continue;
                }
                _ => {}
            }
        }
        if nivel == 0
            && let Some(actual) = salida.last_mut()
        {
            actual.push(c);
        }
    }
    salida
}

fn leer_resultados(valor: &str) -> Vec<Resultado> {
    segmentos(valor)
        .iter()
        .filter_map(|s| leer_segmento(s))
        .collect()
}

fn leer_segmento(segmento: &str) -> Option<Resultado> {
    let mut pares = segmento
        .split_whitespace()
        .filter_map(|t| t.split_once('='));
    let (metodo, resultado) = pares.next()?;
    Some(Resultado {
        metodo: metodo.split('/').next()?.to_ascii_lowercase(),
        resultado: resultado.to_ascii_lowercase(),
        props: pares
            .map(|(k, v)| (k.to_ascii_lowercase(), v.to_owned()))
            .collect(),
    })
}

fn etiquetas(valor: &str) -> HashMap<String, String> {
    valor
        .split(';')
        .filter_map(|par| par.split_once('='))
        .map(|(k, v)| {
            let v = v.split_whitespace().collect();
            (k.trim().to_ascii_lowercase(), v)
        })
        .collect()
}

fn leer_firma(valor: &str) -> Firma {
    let mut t = etiquetas(valor);
    let mut sacar = |k: &str| t.remove(k).unwrap_or_default();
    Firma {
        dominio: sacar("d").to_lowercase(),
        selector: sacar("s"),
        identidad: sacar("i"),
        b: sacar("b"),
    }
}

const MAX_FIRMAS: usize = 100;

fn puntaje(firma: &Firma, r: &Resultado) -> Option<u32> {
    let mut puntos = 0;
    let mut comparar = |prop: &str, coincide: bool, peso: u32| {
        if prop.is_empty() {
            return true;
        }
        puntos += peso;
        coincide
    };
    let (d, s, i, b) = (
        r.prop("header.d"),
        r.prop("header.s"),
        r.prop("header.i"),
        r.prop("header.b"),
    );
    let dominio_i = i.rsplit('@').next().unwrap_or("").to_lowercase();
    let i_coincide = i.eq_ignore_ascii_case(&firma.identidad)
        || dominio_i == firma.dominio
        || dominio_i.ends_with(&format!(".{}", firma.dominio));
    let valido = comparar(d, d.eq_ignore_ascii_case(&firma.dominio), 2)
        && comparar(i, i_coincide, 1)
        && comparar(s, s.eq_ignore_ascii_case(&firma.selector), 2)
        && comparar(b, firma.b.starts_with(b), 8);
    valido.then_some(puntos)
}

fn asociar(auth: &Autenticacion) -> Vec<String> {
    let mut libres: Vec<&Resultado> = auth
        .resultados
        .iter()
        .filter(|r| r.metodo == "dkim")
        .take(100)
        .collect();
    let firmas = &auth.firmas[..auth.firmas.len().min(MAX_FIRMAS)];
    let mut salida = vec![String::new(); firmas.len().max(2)];
    if auth.firmas.is_empty() {
        for (destino, r) in salida.iter_mut().zip(libres) {
            destino.clone_from(&r.resultado);
        }
        return salida;
    }
    for con_datos in [true, false] {
        for (destino, firma) in salida.iter_mut().zip(firmas) {
            if !destino.is_empty() {
                continue;
            }
            let mejor = libres
                .iter()
                .enumerate()
                .filter_map(|(i, r)| puntaje(firma, r).map(|p| (i, p)))
                .filter(|(_, p)| (*p > 0) == con_datos)
                .max_by_key(|(i, p)| (*p, usize::MAX - i));
            if let Some((i, _)) = mejor {
                destino.clone_from(&libres.remove(i).resultado);
            }
        }
    }
    salida
}

impl Autenticacion<'_> {
    fn primero(&self, metodo: &str) -> Resultado {
        self.resultados
            .iter()
            .find(|r| r.metodo == metodo)
            .cloned()
            .unwrap_or_default()
    }

    pub fn filas(&self, from: Option<&str>) -> Vec<Fila> {
        let spf = self.primero("spf");
        let mailfrom = spf.prop("smtp.mailfrom");
        let dominio_spf = dominio::de_direccion(mailfrom);
        let alineado_spf = dominio::comparar(dominio_spf.as_deref(), from);

        let por_firma = asociar(self);
        let firma1 = self.fila_dkim("DKIM (firma 1)", 0, por_firma[0].clone(), from);
        let firma2 = self.fila_dkim("DKIM (firma 2, si hay)", 1, por_firma[1].clone(), from);

        let dmarc = self.primero("dmarc");
        let header_from = dmarc.prop("header.from");
        let alineado_dmarc = self.alineado_dmarc(&spf, &por_firma, from);

        vec![
            Fila {
                mecanismo: "SPF",
                resultado: spf.resultado.clone(),
                dominio: dominio_spf.unwrap_or_default(),
                identidad: mailfrom.to_owned(),
                alineado: alineado_spf,
            },
            firma1,
            firma2,
            Fila {
                mecanismo: "DMARC",
                resultado: dmarc.resultado.clone(),
                dominio: dominio::de_direccion(header_from).unwrap_or_default(),
                identidad: header_from.to_owned(),
                alineado: alineado_dmarc,
            },
            Fila {
                mecanismo: "ARC",
                resultado: Some(self.primero("arc").resultado)
                    .filter(|r| !r.is_empty())
                    .or_else(|| self.no_verificable.is_none().then(|| self.arc_cv.clone()))
                    .unwrap_or_default(),
                dominio: self.arc_dominio.clone(),
                identidad: self.arc_identidad.clone(),
                alineado: "No aplica",
            },
        ]
    }

    fn alineado_dmarc(
        &self,
        spf: &Resultado,
        por_firma: &[String],
        from: Option<&str>,
    ) -> &'static str {
        let Some(from) = from else {
            return "No aplica";
        };
        let alineado = |d: Option<String>| d.is_some_and(|d| dominio::alineados(&d, from));
        let spf_vale =
            spf.resultado == "pass" && alineado(dominio::de_direccion(spf.prop("smtp.mailfrom")));
        let mut dkim = self.resultados.iter().filter(|r| r.metodo == "dkim");
        let resultado_vale = dkim.clone().any(|r| {
            let d = match r.prop("header.d") {
                "" => r.prop("header.i"),
                d => d,
            };
            r.resultado == "pass" && alineado(dominio::de_direccion(d))
        });
        let firma_vale = self
            .firmas
            .iter()
            .zip(por_firma)
            .any(|(f, r)| r == "pass" && alineado(dominio::normalizar(&f.dominio)));
        let hay_datos =
            !spf.resultado.is_empty() || dkim.next().is_some() || !self.firmas.is_empty();
        match () {
            _ if spf_vale || resultado_vale || firma_vale => "Sí",
            _ if hay_datos => "No",
            _ => "No aplica",
        }
    }

    fn fila_dkim(&self, nombre: &'static str, n: usize, res: String, from: Option<&str>) -> Fila {
        let firma = self.firmas.get(n);
        let dominio = firma.and_then(|f| dominio::normalizar(&f.dominio));
        Fila {
            mecanismo: nombre,
            resultado: res,
            alineado: dominio::comparar(dominio.as_deref(), from),
            dominio: dominio.unwrap_or_default(),
            identidad: firma
                .map(|f| format!("d={}; s={}", f.dominio, f.selector))
                .unwrap_or_default(),
        }
    }
}

pub fn tabla(auth: &Autenticacion, from: Option<&str>, censor: &Censor) -> Tabla {
    let mut tabla = Tabla::nueva("Autenticación", COLUMNAS);
    for fila in auth.filas(from) {
        tabla.agregar(vec![
            Celda::fijo(fila.mecanismo),
            Celda::auto(censor.limpiar(&fila.resultado)),
            Celda::analista(),
            Celda::auto(censor.limpiar(&fila.dominio)),
            Celda::auto(censor.limpiar(&fila.identidad)),
            Celda::sugerido(fila.alineado),
            Celda::online(),
            Celda::analista(),
        ]);
    }
    tabla
}
