use super::{
    autenticacion::Autenticacion, dominio, identidades::Identidades, mime::Cuerpo,
    privacidad::Censor, recibidos::Salto, ruta,
};
use crate::modelo::{Celda, Tabla};

const MAX_POR_TIPO: usize = 50;

type Hallazgo = (String, String);

fn reply_to(identidades: &Identidades) -> Option<Hallazgo> {
    let from = identidades.dominio_from()?;
    let otro = identidades
        .de("Reply-To")?
        .dominios
        .iter()
        .find(|d| !dominio::alineados(d, from))?;
    Some((
        format!("Reply-To usa otro dominio ({otro}) que el From ({from})"),
        "Identidades fila 5".to_owned(),
    ))
}

fn no_verificable(auth: &Autenticacion) -> Option<Hallazgo> {
    let id = auth.no_verificable.as_ref()?;
    Some((
        format!(
            "Hay un Authentication-Results que no se puede atribuir al receptor (authserv-id: {id})"
        ),
        "Autenticación fila 2".to_owned(),
    ))
}

fn anclas(cuerpo: &Cuerpo) -> Vec<Hallazgo> {
    cuerpo
        .contenido
        .anclas
        .iter()
        .map(|(mostrado, destino)| {
            (
                format!("El texto de un enlace muestra {mostrado} pero apunta a {destino}"),
                "Cuerpo del correo (ver IOCs)".to_owned(),
            )
        })
        .take(MAX_POR_TIPO)
        .collect()
}

fn pixeles(cuerpo: &Cuerpo) -> impl Iterator<Item = Hallazgo> + '_ {
    cuerpo
        .contenido
        .pixeles
        .iter()
        .take(MAX_POR_TIPO)
        .map(|src| {
            (
                format!("Imagen de 1x1 píxel en el cuerpo: {src}"),
                "Cuerpo del correo".to_owned(),
            )
        })
}

fn tiempos(saltos: &[Salto]) -> impl Iterator<Item = Hallazgo> {
    ruta::deltas(saltos)
        .into_iter()
        .enumerate()
        .filter_map(|(i, delta)| {
            let texto = match delta? {
                d if d < 0 => "La hora retrocede respecto al salto anterior",
                d if d > 3600 => "Pasa más de 1 hora desde el salto anterior",
                _ => return None,
            };
            Some((
                format!("{texto} (salto {})", i + 1),
                format!("Ruta fila {}", i + 2),
            ))
        })
        .take(MAX_POR_TIPO)
}

fn autenticacion(auth: &Autenticacion<'_>, from: Option<&str>) -> impl Iterator<Item = Hallazgo> {
    auth.filas(from)
        .into_iter()
        .enumerate()
        .filter(|(_, f)| f.mecanismo != "ARC" && !f.resultado.is_empty() && f.resultado != "pass")
        .map(|(i, f)| {
            (
                format!("{}: el receptor reporta {}", f.mecanismo, f.resultado),
                format!("Autenticación fila {}", i + 2),
            )
        })
}

pub fn tabla(
    identidades: &Identidades,
    saltos: &[Salto],
    auth: &Autenticacion,
    cuerpo: &Cuerpo,
    censor: &Censor,
) -> Tabla {
    let mut tabla = Tabla::nueva(
        "Hallazgos",
        &[
            "#",
            "Hallazgo",
            "Evidencia (hoja y fila)",
            "Estado",
            "Confianza",
            "ATT&CK",
            "Notas",
        ],
    );
    let todos = reply_to(identidades)
        .into_iter()
        .chain(no_verificable(auth))
        .chain(anclas(cuerpo))
        .chain(pixeles(cuerpo))
        .chain(tiempos(saltos))
        .chain(autenticacion(auth, identidades.dominio_from()));
    for (i, (texto, evidencia)) in todos.enumerate() {
        tabla.agregar(vec![
            Celda::auto((i + 1).to_string()),
            Celda::sugerido(censor.limpiar(&texto)),
            Celda::sugerido(evidencia),
            Celda::sugerido("Hipótesis"),
            Celda::analista(),
            Celda::analista(),
            Celda::analista(),
        ]);
    }
    tabla
}
