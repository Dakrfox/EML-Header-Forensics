use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Origen {
    Fijo,
    Auto,
    Sugerido,
    Online,
    Analista,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Celda {
    pub valor: String,
    pub origen: Origen,
}

impl Celda {
    pub fn nueva(valor: impl Into<String>, origen: Origen) -> Self {
        Self {
            valor: valor.into(),
            origen,
        }
    }
    pub fn fijo(valor: impl Into<String>) -> Self {
        Self::nueva(valor, Origen::Fijo)
    }
    pub fn auto(valor: impl Into<String>) -> Self {
        Self::nueva(valor, Origen::Auto)
    }
    pub fn sugerido(valor: impl Into<String>) -> Self {
        Self::nueva(valor, Origen::Sugerido)
    }
    pub fn online() -> Self {
        Self::nueva("", Origen::Online)
    }
    pub fn analista() -> Self {
        Self::nueva("", Origen::Analista)
    }
    pub fn editable(&self) -> bool {
        self.origen != Origen::Fijo
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Tabla {
    pub nombre: String,
    pub columnas: Vec<String>,
    pub filas: Vec<Vec<Celda>>,
}

impl Tabla {
    pub fn nueva(nombre: &str, columnas: &[&str]) -> Self {
        Self {
            nombre: nombre.to_owned(),
            columnas: columnas.iter().map(|c| (*c).to_owned()).collect(),
            filas: Vec::new(),
        }
    }
    pub fn agregar(&mut self, fila: Vec<Celda>) {
        debug_assert_eq!(
            fila.len(),
            self.columnas.len(),
            "fila mal formada en {}",
            self.nombre
        );
        self.filas.push(fila);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Informe {
    pub archivo: String,
    pub tablas: Vec<Tabla>,
}
