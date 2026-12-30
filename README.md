# EML Header Forensics

EML Header Forensics is a lightweight desktop tool written in Rust that automates the repetitive part of email header investigations. Load an `.eml` file and it computes the file's SHA-256 hash, reconstructs the delivery path, extracts SPF, DKIM, DMARC and ARC results, and compares every sender identity against the From domain. The results fill a structured, defanged case table that analysts can review, complete and export to CSV or JSON. The tool gathers the evidence; the final verdict stays with the analyst.

## Cómo se usa

1. Abre la aplicación.
2. Pulsa **Abrir .eml** o arrastra el archivo a la ventana.
3. Revisa las hojas con las pestañas de abajo y completa lo que falte.
4. Pulsa **Exportar CSV** (un archivo por hoja, en una carpeta nueva) o **Exportar JSON** (todo en un archivo).

El color de cada celda indica de dónde sale el dato:

| Color | Significado |
|---|---|
| Azul | Extraído del correo |
| Amarillo | Sugerido por la app: confírmalo |
| Morado | Requiere una consulta en línea: rellénalo a mano |
| Verde | Lo decides tú |

## Qué rellena

| Hoja | Contenido |
|---|---|
| Caso | Hash, tamaño, asunto, fecha, cuenta receptora |
| Ruta | Un salto por cada `Received`, con hora UTC y tiempo entre saltos |
| Autenticación | SPF, DKIM, DMARC y ARC según el receptor |
| Identidades | From, Sender, Reply-To, Return-Path, Message-ID... |
| IPs, Dominios, IOCs | Indicadores encontrados en headers, cuerpo y adjuntos |
| Hallazgos | Señales observables, siempre como hipótesis |
| Bitácora | Lo que hizo la app, con hora UTC |
| DNS | Vacía: se completa a mano |

## Privacidad y seguridad

- El correo se procesa en memoria: la app no lo guarda, no lo copia y no usa la red.
- Los enlaces y adjuntos nunca se abren.
- IPs, dominios, direcciones y enlaces se muestran defangeados (`example[.]com`, `hxxps://`).
- La dirección del receptor se enmascara, con los fallos conocidos que se indican abajo, y los parámetros de los enlaces se omiten.

**Antes de publicar una exportación, revísala siempre.**

## Límites de la versión 0.1

**Versión en pruebas: todavía no la uses como única fuente en casos reales.** Comprueba a mano la hoja Autenticación, que puede omitir resultados o aceptar los de un remitente malicioso, y revisa que tu dirección no aparezca en lo exportado.

- No consulta DNS, RDAP, ASN ni reputación.
- No valida las firmas DKIM: muestra el resultado que anotó el servidor receptor.
- Archivos de hasta 50 MB.
- Probada solo en Windows 11.

## Compilar desde el código

Necesitas [Rust](https://rustup.rs) y, en Windows, las Build Tools de C++ de Microsoft.

```powershell
git clone https://github.com/Dakrfox/EML-Header-Forensics.git
cd EML-Header-Forensics
cargo run
```

Para crear el ejecutable final, en `target\release\eml-header-forensics.exe`:

```powershell
cargo build --release
```

Para ejecutar las pruebas:

```powershell
cargo test
```

## Estructura

```text
src/
├── main.rs        arranca la app
├── lib.rs         declara los módulos
├── modelo.rs      tipos comunes: Informe, Tabla, Celda
├── analisis/      lee el .eml: un módulo por hoja
├── exportar.rs    CSV y JSON
└── ui/            la ventana
```

La especificación completa está en [docs/ESPECIFICACION.md](docs/ESPECIFICACION.md).
