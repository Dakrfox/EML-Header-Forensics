use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::Duration;

use eframe::egui::{self, ViewportCommand};

use super::estado::{Estado, leer_correo};
use super::{barra, dialogos, inicio, tabla, tema};
use crate::{analisis, exportar, modelo::Informe};

pub enum Accion {
    PedirAbrir,
    ExportarCsv,
    ExportarJson,
    IrAHoja(usize),
    AgregarFila,
    PedirQuitar(usize),
    Editado,
}

pub enum Pregunta {
    Abrir(PathBuf),
    Cerrar,
    Quitar(usize),
}

pub struct Aviso {
    pub texto: String,
    pub es_error: bool,
}

#[derive(Default)]
pub struct App {
    pub estado: Estado,
    pub pregunta: Option<Pregunta>,
    pub aviso: Option<Aviso>,
    cierre_confirmado: bool,
    analizando: Option<Receiver<Result<Informe, String>>>,
}

fn analizar_archivo(ruta: &Path) -> Result<Informe, String> {
    let (nombre, bytes) = leer_correo(ruta)?;
    analisis::analizar(&nombre, &bytes).map_err(|e| e.to_string())
}

impl App {
    pub fn solicitar_apertura(&mut self, ruta: PathBuf) {
        if self.ocupada() {
            return;
        }
        if self.estado.sin_exportar {
            self.pregunta = Some(Pregunta::Abrir(ruta));
        } else {
            self.abrir(ruta);
        }
    }

    pub fn ocupada(&self) -> bool {
        self.analizando.is_some()
    }

    fn abrir(&mut self, ruta: PathBuf) {
        let (envio, recepcion) = channel();
        std::thread::spawn(move || {
            let _ = envio.send(analizar_archivo(&ruta));
        });
        self.analizando = Some(recepcion);
        self.aviso = None;
    }

    pub fn recoger_analisis(&mut self) {
        let Some(recepcion) = &self.analizando else {
            return;
        };
        let resultado = match recepcion.try_recv() {
            Ok(resultado) => resultado,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("El análisis se interrumpió.".to_owned()),
        };
        self.analizando = None;
        match resultado {
            Ok(informe) => self.estado.cargar(informe),
            Err(texto) => self.avisar(texto, true),
        }
    }

    fn avisar(&mut self, texto: String, es_error: bool) {
        self.aviso = Some(Aviso { texto, es_error });
    }

    fn ejecutar(&mut self, accion: Accion, marco: &eframe::Frame) {
        match accion {
            Accion::PedirAbrir => {
                if let Some(ruta) = dialogos::elegir_correo(marco) {
                    self.solicitar_apertura(ruta);
                }
            }
            Accion::ExportarCsv => self.exportar_csv(marco),
            Accion::ExportarJson => self.exportar_json(marco),
            Accion::IrAHoja(hoja) => self.estado.hoja = hoja,
            Accion::AgregarFila => self.estado.agregar_fila(),
            Accion::PedirQuitar(fila) => self.pregunta = Some(Pregunta::Quitar(fila)),
            Accion::Editado => self.estado.sin_exportar = true,
        }
    }

    fn exportar_csv(&mut self, marco: &eframe::Frame) {
        if self.estado.informe.is_none() {
            return;
        }
        if let Some(carpeta) = dialogos::elegir_carpeta(marco) {
            self.exportar_con("Exportación CSV", |informe| {
                let rutas = exportar::a_csv(informe, &carpeta)?;
                let destino = rutas.first().and_then(|r| r.parent()).unwrap_or(&carpeta);
                Ok(format!(
                    "Se guardaron {} archivos CSV en {}",
                    rutas.len(),
                    destino.display()
                ))
            });
        }
    }

    fn exportar_json(&mut self, marco: &eframe::Frame) {
        let Some(informe) = &self.estado.informe else {
            return;
        };
        if let Some(archivo) = dialogos::elegir_json(marco, informe) {
            self.exportar_con("Exportación JSON", |informe| {
                exportar::a_json(informe, &archivo)?;
                Ok(format!("JSON guardado en {}", archivo.display()))
            });
        }
    }

    pub fn exportar_con(
        &mut self,
        accion: &str,
        guardar: impl FnOnce(&Informe) -> std::io::Result<String>,
    ) {
        let Some(mut copia) = self.estado.informe.clone() else {
            return;
        };
        let hojas = copia.tablas.len();
        analisis::bitacora::registrar(&mut copia, accion, &format!("{hojas} hojas"));
        let resultado = guardar(&copia);
        if resultado.is_ok() {
            self.estado.informe = Some(copia);
        }
        self.terminar_exportacion(resultado);
    }

    pub fn terminar_exportacion(&mut self, resultado: std::io::Result<String>) {
        match resultado {
            Ok(texto) => {
                self.estado.sin_exportar = false;
                self.avisar(texto, false);
            }
            Err(e) => self.avisar(format!("No se pudo exportar: {e}"), true),
        }
    }

    pub fn vigilar_cierre(&mut self, ctx: &egui::Context) {
        let cerrando = ctx.input(|i| i.viewport().close_requested());
        if cerrando && self.estado.sin_exportar && !self.cierre_confirmado {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
            self.pregunta = Some(Pregunta::Cerrar);
        }
    }

    pub fn recibir_arrastre(&mut self, ctx: &egui::Context) {
        let ruta = ctx.input(|i| i.raw.dropped_files.first().map(|f| f.path().to_path_buf()));
        if let Some(ruta) = ruta.filter(|_| self.pregunta.is_none()) {
            self.solicitar_apertura(ruta);
        }
    }

    fn preguntar(&mut self, ctx: &egui::Context) {
        let (texto, aceptar) = match &self.pregunta {
            None => return,
            Some(Pregunta::Abrir(_)) => (
                "Hay cambios sin exportar. Si abres otro correo se perderán.",
                "Abrir de todos modos",
            ),
            Some(Pregunta::Cerrar) => (
                "Hay cambios sin exportar. Si cierras la aplicación se perderán.",
                "Cerrar sin exportar",
            ),
            Some(Pregunta::Quitar(_)) => ("¿Quitar esta fila?", "Quitar fila"),
        };
        match dialogos::confirmar(ctx, texto, aceptar) {
            Some(true) => self.confirmado(ctx),
            Some(false) => self.pregunta = None,
            None => {}
        }
    }

    fn confirmado(&mut self, ctx: &egui::Context) {
        match self.pregunta.take() {
            Some(Pregunta::Abrir(ruta)) => self.abrir(ruta),
            Some(Pregunta::Cerrar) => {
                self.cierre_confirmado = true;
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
            Some(Pregunta::Quitar(fila)) => self.estado.quitar_fila(fila),
            None => {}
        }
    }

    pub fn dibujar(&mut self, ui: &mut egui::Ui) -> Option<Accion> {
        let mut accion = None;
        egui::Panel::top("barra").show(ui, |ui| {
            ui.add_enabled_ui(!self.ocupada(), |ui| {
                barra::superior(ui, &self.estado, &mut accion);
            });
            self.mostrar_aviso(ui);
        });
        if self.ocupada() {
            egui::CentralPanel::default().show(ui, inicio::analizando);
            return accion;
        }
        if self.estado.informe.is_some() {
            egui::Panel::bottom("pestanas").show(ui, |ui| {
                barra::pestanas(ui, &self.estado, &mut accion);
            });
        }
        egui::CentralPanel::default().show(ui, |ui| {
            let arrastrando = ui.input(|i| !i.raw.hovered_files.is_empty());
            if self.estado.informe.is_none() {
                inicio::mostrar(ui, arrastrando, &mut accion);
                return;
            }
            if arrastrando {
                ui.strong("Suelta el archivo para abrirlo");
            }
            tabla::mostrar(ui, &mut self.estado, &mut accion);
        });
        accion
    }

    fn mostrar_aviso(&mut self, ui: &mut egui::Ui) {
        let Some(aviso) = &self.aviso else { return };
        let mut cerrar = false;
        ui.horizontal_wrapped(|ui| {
            if aviso.es_error {
                let color = tema::color_error(ui.visuals().dark_mode);
                ui.colored_label(color, &aviso.texto);
            } else {
                ui.label(&aviso.texto);
            }
            cerrar = ui.small_button("Ocultar").clicked();
        });
        if cerrar {
            self.aviso = None;
        }
    }
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _marco: &mut eframe::Frame) {
        self.vigilar_cierre(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, marco: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.recoger_analisis();
        if self.ocupada() {
            ctx.request_repaint_after(Duration::from_millis(50));
        }
        self.recibir_arrastre(&ctx);
        if let Some(accion) = self.dibujar(ui) {
            self.ejecutar(accion, marco);
            ctx.request_repaint();
        }
        self.preguntar(&ctx);
    }
}
