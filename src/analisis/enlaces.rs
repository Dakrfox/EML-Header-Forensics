use super::{
    dominio,
    html::{self, Etiqueta, Pieza, entidades},
    recortar, urls,
};
use std::collections::HashSet;

const MAX_ENLACES: usize = 1_000;
const MAX_TEXTO_ENLACE: usize = 2_000;
const MAX_DESTINOS: usize = 100_000;

pub struct Enlace {
    pub url: String,
    pub adjunto: Option<usize>,
}

#[derive(Default)]
pub struct Contenido {
    pub enlaces: Vec<Enlace>,
    pub correos: Vec<(String, Option<usize>)>,
    pub anclas: Vec<(String, String)>,
    pub destinos: HashSet<String>,
    pub suplantados: Vec<(String, Option<usize>)>,
    pub pixeles: Vec<String>,
    pub recortado: bool,
    vistos: HashSet<String>,
    enganos: HashSet<String>,
}

struct Ancla {
    destino: String,
    texto: String,
    tramos: Vec<(usize, usize)>,
}

#[derive(Default)]
struct Apartados {
    atributos: Vec<(usize, usize)>,
    falsos: Vec<(usize, usize)>,
    cortes: HashSet<usize>,
}

impl Contenido {
    pub fn analizar(&mut self, texto: &str, es_html: bool, adjunto: Option<usize>) {
        if !es_html {
            self.buscar(texto, adjunto);
            return;
        }
        let apartados = self.analizar_html(texto, adjunto);
        let (resto, falso) = separar(texto, apartados);
        self.anotar_suplantados(&entidades(&falso), adjunto);
        self.buscar(&entidades(&resto), adjunto);
    }

    fn buscar(&mut self, texto: &str, adjunto: Option<usize>) {
        for (i, f) in urls::rangos(texto) {
            self.anotar_url(&texto[i..f], adjunto);
        }
        for correo in correos(texto) {
            if self.nuevo(&correo) {
                self.correos.push((correo, adjunto));
            }
        }
    }

    fn anotar_url(&mut self, url: &str, adjunto: Option<usize>) {
        let url = urls::sanear(url);
        if self.nuevo(&url) {
            self.enlaces.push(Enlace { url, adjunto });
        }
    }

    fn anotar_suplantados(&mut self, texto: &str, adjunto: Option<usize>) {
        let palabras = texto.split_whitespace().filter_map(dominio_en_palabra);
        let urls = urls::rangos(texto).filter_map(|(i, f)| urls::host(&texto[i..f]));
        for d in palabras.chain(urls) {
            if self.suplantados.len() < MAX_ENLACES && self.enganos.insert(format!("texto:{d}")) {
                self.suplantados.push((d, adjunto));
            }
        }
    }

    fn nuevo(&mut self, valor: &str) -> bool {
        if self.vistos.len() >= MAX_ENLACES {
            self.recortado = true;
            return false;
        }
        self.vistos.insert(valor.to_owned())
    }

    fn analizar_html(&mut self, texto: &str, adjunto: Option<usize>) -> Apartados {
        let base = html::piezas(texto)
            .find_map(|p| match p {
                Pieza::Abre(e) if e.nombre == "base" => e.atributo("href"),
                _ => None,
            })
            .and_then(|v| urls::resolver(&entidades(v), None));
        let mut apartados = Apartados::default();
        let mut abierta: Option<Ancla> = None;
        for pieza in html::piezas(texto) {
            match pieza {
                Pieza::Texto(desde, t) => {
                    if let Some(a) = abierta.as_mut() {
                        a.tramos.push((desde, desde + t.len()));
                        anadir_texto(&mut a.texto, t);
                    }
                }
                Pieza::Abre(e) => {
                    if matches!(e.nombre.as_str(), "a" | "area") {
                        self.cerrar(&mut abierta, &mut apartados);
                    }
                    let destino = self.atributos_url(texto, &e, &base, &mut apartados, adjunto);
                    if e.nombre == "a" {
                        abierta = destino.map(|destino| Ancla {
                            destino,
                            texto: String::new(),
                            tramos: Vec::new(),
                        });
                    }
                    self.pixel(&e);
                    separar_bloque(&mut abierta, &e.nombre);
                }
                Pieza::Cierra(nombre) if nombre == "a" => {
                    self.cerrar(&mut abierta, &mut apartados);
                }
                Pieza::Cierra(nombre) => separar_bloque(&mut abierta, &nombre),
            }
        }
        let mut sobrante = Apartados::default();
        self.cerrar(&mut abierta, &mut sobrante);
        apartados
    }

    fn atributos_url(
        &mut self,
        texto: &str,
        etiqueta: &Etiqueta<'_>,
        base: &Option<String>,
        apartados: &mut Apartados,
        adjunto: Option<usize>,
    ) -> Option<String> {
        let buscado = match etiqueta.nombre.as_str() {
            "a" | "area" | "link" => "href",
            "img" | "iframe" => "src",
            "form" => "action",
            _ => return None,
        };
        let valor = etiqueta.atributo(buscado)?;
        let url = urls::resolver(&entidades(valor), base.as_deref())?;
        let desde = valor.as_ptr() as usize - texto.as_ptr() as usize;
        apartados.atributos.push((desde, desde + valor.len()));
        self.anotar_url(&url, adjunto);
        if !matches!(etiqueta.nombre.as_str(), "a" | "area") {
            return None;
        }
        if let Some(host) = urls::host(&url)
            && self.destinos.len() < MAX_DESTINOS
        {
            self.destinos
                .insert(dominio::organizacional(&host).to_owned());
        }
        Some(url)
    }

    fn pixel(&mut self, etiqueta: &Etiqueta<'_>) {
        if etiqueta.nombre != "img" || self.pixeles.len() >= 100 {
            return;
        }
        let uno = |a| {
            etiqueta
                .atributo(a)
                .is_some_and(|v| matches!(v.trim(), "1" | "1px"))
        };
        if uno("width") && uno("height") {
            let src = entidades(etiqueta.atributo("src").unwrap_or(""));
            self.pixeles.push(urls::sanear(&src));
        }
    }

    fn cerrar(&mut self, abierta: &mut Option<Ancla>, apartados: &mut Apartados) {
        let Some(mut ancla) = abierta.take() else {
            return;
        };
        let visible = entidades(&ancla.texto).replace(invisible, "");
        if let Some(hallado) = engano(&visible, &ancla.destino) {
            apartados
                .cortes
                .extend(ancla.tramos.last().map(|(_, f)| *f));
            apartados.falsos.append(&mut ancla.tramos);
            if self.anclas.len() < MAX_ENLACES && self.enganos.insert(format!("{hallado:?}")) {
                self.anclas.push(hallado);
            }
        }
    }
}

fn invisible(c: char) -> bool {
    matches!(
        c,
        '\u{AD}' | '\u{200B}'..='\u{200F}' | '\u{2060}' | '\u{FEFF}'
    )
}

fn anadir_texto(destino: &mut String, trozo: &str) {
    if destino.len() >= MAX_TEXTO_ENLACE {
        return;
    }
    if trozo.starts_with(char::is_whitespace) && !destino.ends_with(' ') {
        destino.push(' ');
    }
    for (i, palabra) in trozo.split_whitespace().enumerate() {
        if destino.len() >= MAX_TEXTO_ENLACE {
            return;
        }
        if i > 0 {
            destino.push(' ');
        }
        destino.push_str(recortar(palabra, MAX_TEXTO_ENLACE));
    }
    if trozo.ends_with(char::is_whitespace) && !destino.ends_with(' ') {
        destino.push(' ');
    }
}

fn separar_bloque(abierta: &mut Option<Ancla>, nombre: &str) {
    let bloque = matches!(nombre, "br" | "p" | "div" | "td" | "tr" | "li" | "table");
    if let Some(a) = abierta.as_mut()
        && bloque
        && a.texto.len() < MAX_TEXTO_ENLACE
    {
        a.texto.push(' ');
    }
}

fn separar(html: &str, apartados: Apartados) -> (String, String) {
    let mut falso = String::new();
    for &(i, f) in &apartados.falsos {
        falso.push_str(&html[i..f]);
        if apartados.cortes.contains(&f) {
            falso.push(' ');
        }
    }
    let mut quitar = apartados.atributos;
    quitar.extend(apartados.falsos);
    quitar.sort_unstable();
    let mut resto = String::with_capacity(html.len());
    let mut previo = 0;
    for (i, f) in quitar {
        if i >= previo {
            resto.push_str(&html[previo..i]);
            resto.push(' ');
        }
        previo = previo.max(f);
    }
    resto.push_str(&html[previo..]);
    (resto, falso)
}

fn engano(texto: &str, href: &str) -> Option<(String, String)> {
    let destino = dominio::normalizar(&urls::host(href)?)?;
    let mostrado = texto.split_whitespace().find_map(dominio_en_palabra)?;
    (!dominio::alineados(&mostrado, &destino)).then_some((mostrado, destino))
}

fn dominio_en_palabra(w: &str) -> Option<String> {
    let w = w.trim_matches(['(', ')', '<', '>', ',', ':', ';', '!', '?', '.']);
    let host = urls::host(w).unwrap_or_else(|| {
        let sin_ruta = w.split('/').next().unwrap_or(w);
        sin_ruta.rsplit('@').next().unwrap_or(sin_ruta).to_owned()
    });
    let d = dominio::normalizar(&host)?;
    let conocido = psl::suffix(d.as_bytes()).is_some_and(|s| s.is_known());
    let es_archivo = [".zip", ".mov", ".pdf", ".doc", ".exe"]
        .iter()
        .any(|e| d.ends_with(e));
    (conocido && !es_archivo).then_some(d)
}

fn correos(texto: &str) -> impl Iterator<Item = String> + '_ {
    texto
        .split(|c: char| !(c.is_alphanumeric() || "._+-@".contains(c)))
        .filter(|w| w.len() <= 320)
        .filter_map(|w| {
            let w = w.trim_matches(['.', '-']);
            let (local, dom) = w.split_once('@')?;
            let dom = dominio::normalizar(dom)?;
            (!local.is_empty()).then(|| format!("{local}@{dom}"))
        })
}
