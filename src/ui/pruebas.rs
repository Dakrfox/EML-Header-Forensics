use eframe::egui;

use super::app::{Accion, App, Pregunta};
use super::estado::{Estado, LIMITE_BYTES, leer_correo, permite_filas};
use crate::modelo::{Celda, Informe, Tabla};

fn demo() -> Informe {
    let mut fija = Tabla::nueva("Resumen", &["Campo", "Valor", "Verificación"]);
    fija.agregar(vec![
        Celda::fijo("Asunto"),
        Celda::auto("Revisión de la señal ".repeat(200)),
        Celda::analista(),
    ]);
    fija.agregar(vec![
        Celda::fijo("País"),
        Celda::sugerido("España"),
        Celda::online(),
    ]);
    let mut libre = Tabla::nueva("Enlaces", &["URL", "Nota"]);
    libre.agregar(vec![
        Celda::auto("http://ejemplo.invalid/x"),
        Celda::analista(),
    ]);
    Informe {
        archivo: "demo.eml".to_owned(),
        tablas: vec![fija, libre, Tabla::nueva("Adjuntos", &["Nombre"])],
    }
}

fn estado_con_demo() -> Estado {
    let mut estado = Estado::default();
    estado.cargar(demo());
    estado
}

fn filas(estado: &Estado) -> usize {
    estado
        .informe
        .as_ref()
        .map_or(0, |i| i.tablas[estado.hoja].filas.len())
}

#[test]
fn las_hojas_fijas_no_admiten_filas() {
    let mut estado = estado_con_demo();
    estado.agregar_fila();
    estado.quitar_fila(0);
    assert_eq!(filas(&estado), 2);
    assert!(!estado.sin_exportar);
}

#[test]
fn agregar_y_quitar_marcan_cambios() {
    let mut estado = estado_con_demo();
    estado.hoja = 2;
    estado.agregar_fila();
    assert_eq!(filas(&estado), 1);
    assert!(estado.sin_exportar);
    estado.sin_exportar = false;
    estado.quitar_fila(5);
    assert!(
        !estado.sin_exportar,
        "quitar una fila inexistente no cambia nada"
    );
    estado.quitar_fila(0);
    assert_eq!(filas(&estado), 0);
    assert!(estado.sin_exportar);
    assert!(estado.informe.is_some_and(|i| permite_filas(&i.tablas[2])));
}

#[test]
fn cargar_reinicia_el_estado() {
    let mut estado = estado_con_demo();
    estado.hoja = 1;
    estado.sin_exportar = true;
    estado.cargar(demo());
    assert_eq!((estado.hoja, estado.sin_exportar), (0, false));
}

#[test]
fn solo_una_exportacion_correcta_limpia_los_cambios() {
    let mut app = App::default();
    app.estado.sin_exportar = true;
    app.terminar_exportacion(Err(std::io::Error::other("disco lleno")));
    assert!(app.estado.sin_exportar);
    assert!(app.aviso.as_ref().is_some_and(|a| a.es_error));
    app.terminar_exportacion(Ok("listo".to_owned()));
    assert!(!app.estado.sin_exportar);
}

#[test]
fn abrir_con_cambios_pide_confirmacion() {
    let mut app = App::default();
    app.estado.cargar(demo());
    app.estado.sin_exportar = true;
    app.solicitar_apertura("otro.eml".into());
    assert!(app.pregunta.is_some());
    assert_eq!(app.estado.informe, Some(demo()));
}

#[test]
fn rechaza_archivos_demasiado_grandes_y_carpetas() {
    let ruta = std::env::temp_dir().join(format!("eml-ui-{}.eml", std::process::id()));
    let archivo = std::fs::File::create(&ruta).expect("crear archivo de prueba");
    archivo.set_len(LIMITE_BYTES + 1).expect("agrandar archivo");
    drop(archivo);
    let grande = leer_correo(&ruta);
    let _ = std::fs::remove_file(&ruta);
    assert!(grande.is_err_and(|e| e.contains("50 MB")));
    assert!(leer_correo(&std::env::temp_dir()).is_err());
}

#[test]
fn dibuja_todas_las_pantallas() {
    let ctx = egui::Context::default();
    let mut app = App::default();
    let fotograma = |app: &mut App| {
        correr(&ctx, entrada(vec![]), |ui| {
            app.dibujar(ui);
        });
    };
    fotograma(&mut app);
    app.estado.cargar(demo());
    for hoja in 0..3 {
        app.estado.hoja = hoja;
        fotograma(&mut app);
        fotograma(&mut app);
    }
    assert!(!app.estado.sin_exportar, "dibujar no debe marcar cambios");
}

fn entrada(eventos: Vec<egui::Event>) -> egui::RawInput {
    egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(900.0, 600.0),
        )),
        events: eventos,
        ..Default::default()
    }
}

fn posicion(forma: &egui::Shape, texto: &str) -> Option<egui::Pos2> {
    match forma {
        egui::Shape::Text(t) if t.galley.text() == texto => Some(t.pos + egui::vec2(3.0, 3.0)),
        egui::Shape::Vec(formas) => formas.iter().find_map(|f| posicion(f, texto)),
        _ => None,
    }
}

#[test]
fn escribir_en_una_celda_avisa_del_cambio() {
    let ctx = egui::Context::default();
    let mut app = App::default();
    app.estado.cargar(demo());
    app.estado.hoja = 1;
    let mut editado = false;
    let mut fotograma = |app: &mut App, eventos| {
        let salida = correr(&ctx, entrada(eventos), |ui| {
            editado |= matches!(app.dibujar(ui), Some(Accion::Editado));
        });
        salida.shapes
    };
    fotograma(&mut app, vec![]);
    let formas = fotograma(&mut app, vec![]);
    let punto = formas
        .iter()
        .find_map(|f| posicion(&f.shape, "http://ejemplo.invalid/x"))
        .expect("la celda debe estar a la vista");
    let boton = |pressed| egui::Event::PointerButton {
        pos: punto,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    fotograma(
        &mut app,
        vec![egui::Event::PointerMoved(punto), boton(true)],
    );
    fotograma(&mut app, vec![boton(false)]);
    fotograma(&mut app, vec![egui::Event::Text("z".to_owned())]);
    assert!(editado);
    let valor = &app.estado.informe.expect("informe").tablas[1].filas[0][0].valor;
    assert!(valor.contains('z'));
}

#[test]
fn cerrar_con_cambios_pregunta_primero() {
    let ctx = egui::Context::default();
    let mut app = App::default();
    let cierre = || {
        let mut e = entrada(vec![]);
        let vista = e.viewports.entry(egui::ViewportId::ROOT).or_default();
        vista.events.push(egui::ViewportEvent::Close);
        e
    };
    correr(&ctx, cierre(), |ui| app.vigilar_cierre(ui.ctx()));
    assert!(
        app.pregunta.is_none(),
        "sin cambios se cierra sin preguntar"
    );
    app.estado.sin_exportar = true;
    let salida = correr(&ctx, cierre(), |ui| app.vigilar_cierre(ui.ctx()));
    assert!(matches!(app.pregunta, Some(Pregunta::Cerrar)));
    let ordenes = &salida.viewport_output[&egui::ViewportId::ROOT].commands;
    assert!(ordenes.contains(&egui::ViewportCommand::CancelClose));
}

#[derive(Debug)]
struct Soltado(std::path::PathBuf);

impl egui::DroppedFile for Soltado {
    fn path(&self) -> &std::path::Path {
        &self.0
    }
    fn bytes(&self) -> Result<Vec<u8>, String> {
        Err("la app lee por la ruta".to_owned())
    }
}

#[test]
fn soltar_un_archivo_con_cambios_pregunta_primero() {
    let ctx = egui::Context::default();
    let mut app = App::default();
    app.estado.sin_exportar = true;
    let mut e = entrada(vec![]);
    e.dropped_files
        .push(std::sync::Arc::new(Soltado("otro.eml".into())));
    correr(&ctx, e, |ui| app.recibir_arrastre(ui.ctx()));
    assert!(matches!(app.pregunta, Some(Pregunta::Abrir(_))));
}

fn correr(
    ctx: &egui::Context,
    entrada: egui::RawInput,
    dibujo: impl FnMut(&mut egui::Ui),
) -> egui::FullOutput {
    let mut salida = ctx.run_ui(entrada, dibujo);
    salida.textures_delta.clear();
    salida
}

#[test]
fn la_bitacora_anota_solo_las_exportaciones_que_funcionan() {
    let mut app = App::default();
    let informe = crate::analisis::analizar("p.eml", b"From: a@example.com\n").expect("correo");
    app.estado.cargar(informe);
    let filas = |app: &App| {
        let informe = app.estado.informe.as_ref().expect("informe");
        informe.tablas.last().expect("bitácora").filas.len()
    };
    let antes = filas(&app);

    app.exportar_con("Exportación JSON", |_| {
        Err(std::io::Error::other("disco lleno"))
    });
    assert_eq!(filas(&app), antes);

    app.exportar_con("Exportación JSON", |copia| {
        assert_eq!(
            copia.tablas.last().expect("bitácora").filas.len(),
            antes + 1
        );
        Ok(String::new())
    });
    assert_eq!(filas(&app), antes + 1);
}

fn esperar(app: &mut App) {
    for _ in 0..500 {
        app.recoger_analisis();
        if !app.ocupada() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("el análisis no terminó");
}

#[test]
fn analiza_en_segundo_plano_y_conserva_el_informe_si_falla() {
    let ruta = std::env::temp_dir().join(format!("eml-hilo-{}.eml", std::process::id()));
    std::fs::write(&ruta, "From: a@example.com\n").expect("crear correo de prueba");
    let mut app = App::default();
    app.solicitar_apertura(ruta.clone());
    assert!(app.ocupada());
    let ctx = egui::Context::default();
    correr(&ctx, entrada(vec![]), |ui| {
        app.dibujar(ui);
    });
    esperar(&mut app);
    let _ = std::fs::remove_file(&ruta);
    let informe = app.estado.informe.clone().expect("informe");
    assert_eq!(informe.tablas.len(), 10);

    app.solicitar_apertura(ruta);
    esperar(&mut app);
    assert!(app.aviso.as_ref().is_some_and(|a| a.es_error));
    assert_eq!(app.estado.informe, Some(informe));
}
