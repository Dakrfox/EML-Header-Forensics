use eframe::egui;
use egui_extras::{Column, TableBuilder};

use super::app::Accion;
use super::estado::{Estado, permite_filas};
use super::tema;
use crate::modelo::{Celda, Tabla};

const ALTO_MIN: f32 = 24.0;
const ALTO_MAX: f32 = 160.0;
const ANCHO_QUITAR: f32 = 60.0;

pub fn mostrar(ui: &mut egui::Ui, estado: &mut Estado, accion: &mut Option<Accion>) {
    let (hoja, generacion) = (estado.hoja, estado.generacion);
    let Some(tabla) = estado.informe.as_mut().and_then(|i| i.tablas.get_mut(hoja)) else {
        ui.label("El informe no tiene hojas.");
        return;
    };
    if tabla.filas.is_empty() {
        explicar_vacia(ui, tabla);
    }
    egui::ScrollArea::horizontal()
        .id_salt(("horizontal", hoja))
        .auto_shrink(false)
        .show(ui, |ui| {
            dibujar(ui, tabla, (hoja, generacion), accion);
        });
}

fn explicar_vacia(ui: &mut egui::Ui, tabla: &Tabla) {
    ui.label(format!(
        "La hoja «{}» no tiene filas: en este correo no se encontraron datos para ella. \
         Puedes completarla a mano con «Agregar fila».",
        tabla.nombre
    ));
    ui.add_space(6.0);
}

fn dibujar(
    ui: &mut egui::Ui,
    tabla: &mut Tabla,
    (hoja, generacion): (usize, u64),
    accion: &mut Option<Accion>,
) {
    let quitar = permite_filas(tabla) && !tabla.filas.is_empty();
    let n = tabla.columnas.len();
    let ancho = (ui.available_width() / n.max(1) as f32 - 20.0).clamp(160.0, 420.0);

    let mut constructor = TableBuilder::new(ui)
        .id_salt(("hoja", hoja))
        .striped(true)
        .auto_shrink(false)
        .max_scroll_height(f32::INFINITY);
    if quitar {
        constructor = constructor.column(Column::exact(ANCHO_QUITAR));
    }
    let columna = Column::initial(ancho)
        .at_least(80.0)
        .clip(true)
        .resizable(true);
    let Tabla {
        columnas, filas, ..
    } = tabla;

    constructor
        .columns(columna, n)
        .header(ALTO_MIN, |mut cabecera| {
            if quitar {
                cabecera.col(|_| {});
            }
            for nombre in columnas.iter() {
                cabecera.col(|ui| {
                    ui.strong(nombre);
                });
            }
        })
        .body(|mut cuerpo| {
            let primera = usize::from(quitar);
            let anchos = cuerpo.widths()[primera..].to_vec();
            let altos: Vec<f32> = filas
                .iter()
                .map(|f| alto_fila(cuerpo.ui_mut(), f, &anchos))
                .collect();
            cuerpo.heterogeneous_rows(altos.iter().copied(), |mut renglon| {
                let i = renglon.index();
                let alto = altos.get(i).copied().unwrap_or(ALTO_MIN);
                if quitar {
                    renglon.col(|ui| {
                        if ui.button("Quitar").clicked() {
                            *accion = Some(Accion::PedirQuitar(i));
                        }
                    });
                }
                let Some(fila) = filas.get_mut(i) else { return };
                for (j, celda) in fila.iter_mut().enumerate() {
                    renglon.col(|ui| {
                        ui.push_id((generacion, i, j), |ui| {
                            if mostrar_celda(ui, celda, alto) {
                                *accion = Some(Accion::Editado);
                            }
                        });
                    });
                }
            });
        });
}

fn alto_fila(ui: &egui::Ui, fila: &[Celda], anchos: &[f32]) -> f32 {
    let fuente = egui::TextStyle::Body.resolve(ui.style());
    fila.iter()
        .zip(anchos)
        .map(|(celda, ancho)| {
            let muestra: String = celda.valor.chars().take(2000).collect();
            let texto = ui.painter().layout(
                muestra,
                fuente.clone(),
                egui::Color32::PLACEHOLDER,
                (ancho - 10.0).max(20.0),
            );
            texto.size().y + 8.0
        })
        .fold(ALTO_MIN, f32::max)
        .min(ALTO_MAX)
}

fn mostrar_celda(ui: &mut egui::Ui, celda: &mut Celda, alto: f32) -> bool {
    if alto < ALTO_MAX {
        return contenido(ui, celda);
    }
    egui::ScrollArea::vertical()
        .max_height(alto)
        .show(ui, |ui| contenido(ui, celda))
        .inner
}

fn contenido(ui: &mut egui::Ui, celda: &mut Celda) -> bool {
    let fondo = tema::fondo(celda.origen, ui.visuals().dark_mode);
    let Some(fondo) = fondo.filter(|_| celda.editable()) else {
        ui.add(egui::Label::new(&celda.valor).wrap());
        return false;
    };
    ui.add(
        egui::TextEdit::multiline(&mut celda.valor)
            .desired_rows(1)
            .desired_width(f32::INFINITY)
            .background_color(fondo),
    )
    .changed()
}
