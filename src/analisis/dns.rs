use crate::modelo::Tabla;

pub fn tabla() -> Tabla {
    Tabla::nueva(
        "DNS",
        &[
            "Nombre consultado",
            "Tipo",
            "Valor de la respuesta",
            "TTL",
            "Consultado (UTC)",
            "Comando o herramienta",
            "Para qué",
            "Notas",
        ],
    )
}
