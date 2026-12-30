# Decisiones sobre la especificación

Estas decisiones mandan sobre el texto de abajo cuando no coinciden.

1. **SHA-256** en minúsculas.
2. **Privacidad:** `To` y `Delivered-To` se enmascaran ya en el análisis, siempre (`lu***[@]***le[.]com`). No hay interruptor. La dirección completa del receptor tampoco debe aparecer en otras celdas (Received `for`, otros X- headers, enlaces, IOCs).
3. **URL:** solo se muestra esquema, host y ruta. Los parámetros se reemplazan por `?[parámetros omitidos]`, porque suelen llevar tokens del destinatario.
4. **Dominio organizacional:** crate `psl` (lista embebida, sin red).
5. **Hallazgos:** la app sí propone hallazgos SUGERIDOS, solo con hechos observables: Reply-To con otro dominio, texto de un enlace que muestra un dominio distinto al del destino, imagen de 1x1, más de 1 hora entre saltos, delta negativo, SPF/DKIM/DMARC distinto de pass. Estado `Hipótesis`, sin afirmar intención.
6. **"¿Confiable?"** en Ruta queda para el analista: decidirlo exige conocer la infraestructura receptora.
7. **JSON:** serialización directa de `Informe` (`archivo`, `tablas`, cada celda con `valor` y `origen`).
8. **Edición:** todo se puede corregir salvo los textos fijos.
9. **Ruta:** una fila por Received real, sin filas vacías de relleno.
10. **Límite:** 50 MB por archivo, controlado en la interfaz.
11. **Listas desplegables y filtros por columna:** fuera de la versión 1.

---

# Especificación: EML Header Forensics v1

Fuente: plantilla.txt (plantilla Excel vacía). Esta especificación no define tecnología; solo qué hace la app.

## 0. Convenciones

- **Clases de campo**
  - **AUTO**: la app lo extrae o calcula del .eml.
  - **SUGERIDO**: la app propone el valor; el analista lo confirma o corrige.
  - **ONLINE**: vacío en v1 (requiere DNS, RDAP o reputación). Editable a mano.
  - **ANALISTA**: vacío; lo escribe el analista.
- **Defang** en todo valor visible o exportado (IP, dominio, URL, email, IOC): `.` → `[.]`, `@` → `[@]`, `http` → `hxxp`. `https` → `hxxps` (decisión propia, ver Dudas).
- **Textos fijos**: se copian de la plantilla literalmente.
- **Listas**: cada columna con lista usa la validación de la hoja oculta "Dropdown options" (no se exporta). Un valor fuera de lista se guarda tal cual y se marca; la validación no bloquea.
- **Nombres de hoja y encabezados**: exactos a la plantilla, mismo orden.

## 1. Hojas

Orden: Caso, Ruta, Autenticación, Identidades, DNS, IPs, Dominios, IOCs, Hallazgos, Bitácora.
Se exportan a CSV y al JSON. "Guía" y "Dropdown options" no se exportan (documentación y fuente de listas).

### 1.1 Hoja Caso
Columnas: `Campo` | `Valor` | `De dónde sale` (texto fijo, se conserva).

| Campo | Clase | Origen / regla |
|---|---|---|
| ID del caso | ANALISTA | Libre, por ejemplo CASO-001 |
| Analista | ANALISTA | Nombre del analista |
| Inicio del análisis (UTC) | AUTO | Momento de carga, ISO 8601 en UTC con `Z` |
| Cuenta receptora | AUTO | `Delivered-To`; enmascarada en exportación (§4) |
| Cómo se exportó | ANALISTA | Libre (ej. Gmail > Mostrar original > Descargar original) |
| Nombre del archivo | AUTO | Nombre base del .eml |
| Tamaño (bytes) | AUTO | Longitud del archivo |
| SHA-256 | AUTO | Hex en mayúsculas, igual que `Get-FileHash` |
| Hash verificado de nuevo | ANALISTA | Fecha y resultado de la re-verificación |
| Asunto | AUTO | `Subject` decodificado (RFC 2047) |
| Fecha del correo (Date) | AUTO | Valor original de `Date` sin normalizar |
| Tipo de correo | ANALISTA | Lista A1:A5 |
| Veredicto final | ANALISTA | Una frase |
| Confianza del veredicto | ANALISTA | Lista B1:B3 |

### 1.2 Hoja Ruta
Filas fijas: A2:A9 = 1 a 8. K2 = `El más antiguo: el Received de más abajo`. Si hay más de 8 saltos, la app añade filas.

| Columna | Clase | Origen / regla |
|---|---|---|
| Salto | AUTO | 1 = Received más bajo |
| Receptor (by) | AUTO | Campo `by` |
| Emisor declarado (from / HELO) | AUTO | Campo `from` |
| IP del emisor | AUTO | IP entre corchetes; IPv4 o IPv6; defang |
| rDNS / PTR de la IP | ONLINE | |
| Hora original (con zona) | AUTO | Fecha del Received con su offset |
| Hora UTC | AUTO | Hora original menos su offset |
| Delta vs. salto anterior | AUTO | `±HH:MM:SS`. Salto 1 vacío. Negativo: se muestra con aviso visual |
| TLS / protocolo | AUTO | Cláusula `with` (ESMTP, ESMTPS, ESMTPSA, etc.) y `TLS` si aparece |
| ¿Confiable? | ANALISTA | Lista C1:C3 (Sí, No, Parcial) |
| Notas | ANALISTA | |

### 1.3 Hoja Autenticación
Filas fijas: A2 `SPF`, A3 `DKIM (firma 1)`, A4 `DKIM (firma 2, si hay)`, A5 `DMARC`, A6 `ARC`.

| Columna | Clase | Origen / regla |
|---|---|---|
| Mecanismo | (fijo) | Texto de la fila |
| Resultado del receptor | AUTO | Token tras `spf=`, `dkim=`, `dmarc=`, `arc=` en el `Authentication-Results` superior |
| Mi verificación | ANALISTA | Lista E1:E7 (pass, fail, softfail, neutral, none, temperror, permerror) |
| Dominio evaluado | AUTO | SPF: dominio de `smtp.mailfrom`. DKIM: `d=`. DMARC: `header.from`. ARC: `d=` del ARC-Seal |
| Identidad usada | AUTO | SPF: `smtp.mailfrom`. DKIM: `d=` y `s=`. DMARC: `header.from`. ARC: `cv=` y ARC-Authentication-Results |
| ¿Alineado con From? | SUGERIDO | Lista D1:D3 (Sí, No, No aplica). ARC: No aplica. Regla §2.8 |
| Registro DNS que lo respalda | ONLINE | |
| Notas | ANALISTA | |

### 1.4 Hoja Identidades
Filas fijas (A2:A13): `From (nombre visible)`, `From (dirección)`, `Sender`, `Reply-To`, `Return-Path`, `envelope-from (en un Received)`, `Message-ID`, `List-Unsubscribe`, `X-Mailer / User-Agent`, `Otros X- headers`, `To`, `Delivered-To`.

| Columna | Clase | Origen / regla |
|---|---|---|
| Campo | (fijo) | Fila |
| Valor (defangeado) | AUTO | Valor del header; `<>` si el Return-Path es vacío. Varios valores separados por `; ` |
| Dominio | AUTO | Dominio extraído del Valor; vacío si no hay |
| ¿Mismo dominio que From? | SUGERIDO | Lista F1:F3 (Sí, No, No aplica). Comparación con el dominio de From (dirección) |
| Por qué importa | (fijo) | Texto de la fila, se conserva |
| Observación | ANALISTA | |

`To` y `Delivered-To` se enmascaran en exportación (§4).

### 1.5 Hoja DNS
Sin filas en v1. Todas las columnas ONLINE salvo las tres últimas.

| Columna | Clase | Origen / regla |
|---|---|---|
| Nombre consultado | ONLINE | |
| Tipo | ONLINE | Lista B2:B21 (A, AAAA, MX, TXT, CNAME, PTR, NS, SOA) |
| Valor de la respuesta | ONLINE | |
| TTL | ONLINE | |
| Consultado (UTC) | ONLINE | |
| Comando o herramienta | ANALISTA | Comando que usó, para trazabilidad |
| Para qué | ANALISTA | |
| Notas | ANALISTA | |

### 1.6 Hoja IPs
Una fila por IP única.
Fuentes de IP: Received (Ruta), `client-ip` de `Authentication-Results`, `X-Originating-IP`.

| Columna | Clase | Origen / regla |
|---|---|---|
| IP (defangeada) | AUTO | Desde Received y headers de autenticación |
| PTR / rDNS | ONLINE | |
| ASN | ONLINE | |
| Organización | ONLINE | |
| País | ONLINE | |
| Rango (CIDR) | ONLINE | |
| Reputación (fuente: puntaje) | ONLINE | |
| Listas negras | ONLINE | |
| Consultado (UTC) | ONLINE | |
| Notas | SUGERIDO | `IP privada o reservada` cuando aplique (§2.10) |

### 1.7 Hoja Dominios
Una fila por dominio único. Fuentes: From, Sender, Reply-To, Return-Path, `d=` de DKIM, dominio de Message-ID, List-Unsubscribe, To, dominios de enlaces del cuerpo (solo como texto; no se abren).

| Columna | Clase | Origen / regla |
|---|---|---|
| Dominio (defangeado) | AUTO | |
| Rol en el correo | AUTO | Lista I1:I8 (From, Return-Path / Sender, Reply-To, DKIM d=, Message-ID, HELO / PTR, Enlace en el cuerpo, List-Unsubscribe). Varios roles separados por `; ` |
| Creado (RDAP) | ONLINE | |
| Consultado (UTC) | ONLINE | |
| Edad (días) | ONLINE | |
| Registrador | ONLINE | |
| NS | ONLINE | |
| MX | ONLINE | |
| SPF / DMARC publicados | ONLINE | |
| ¿Imita una marca? | ANALISTA | Lista H1:H3 (Sí, No, Posible) |
| Notas | ANALISTA | |

### 1.8 Hoja IOCs
| Columna | Clase | Origen / regla |
|---|---|---|
| Tipo | AUTO | Lista L1:L8 (domain, url, ip, email, md5, sha1, sha256, filename) |
| Valor (defangeado) | AUTO | Ver tipos en §2.11 |
| Contexto | AUTO | Dónde aparece: `Received salto 3`, `From`, `Adjunto 1`, `Enlace en el cuerpo` |
| Fuente | AUTO | Lista M1:M4 (Header, Cuerpo, Adjunto, DNS / OSINT). En v1 solo Header, Cuerpo o Adjunto |
| Confianza | ANALISTA | Lista K1:K3 (Alta, Media, Baja) |
| ¿Publicable? | ANALISTA | Lista J1:J2 (Sí, No) |

### 1.9 Hoja Hallazgos
La app no crea hallazgos en v1; los escribe el analista.

| Columna | Clase | Origen / regla |
|---|---|---|
| # | AUTO | Numeración |
| Hallazgo | ANALISTA | |
| Evidencia (hoja y fila) | ANALISTA | Ej. `Autenticación fila 5` |
| Estado | ANALISTA | Lista O1:O3 (Hipótesis, Confirmado, Descartado) |
| Confianza | ANALISTA | Lista N1:N3 (Alta, Media, Baja) |
| ATT&CK | ANALISTA | ID de técnica |
| Notas | ANALISTA | |

### 1.10 Hoja Bitácora
Cada acción de la app se registra sola (AUTO). El analista añade sus filas (ANALISTA).

| Columna | Clase | Origen / regla |
|---|---|---|
| Hora (UTC) | AUTO / ANALISTA | ISO 8601 UTC |
| Acción | AUTO / ANALISTA | Ej. `Carga de archivo`, `Cálculo SHA-256`, `Exportación CSV`, `Error de parseo` |
| Herramienta | AUTO / ANALISTA | Nombre y versión de la app, o la herramienta usada |
| Resultado | AUTO / ANALISTA | Texto corto. Incluye fallos |
| Hash después (si aplica) | AUTO | SHA-256 tras la acción, si la hay |

## 2. Reglas de extracción

1. **Desplegado de headers**: una línea que empieza por espacio o tabulación continúa la anterior. Los nombres de header no distinguen mayúsculas.
2. **Orden de Received**: se leen de abajo hacia arriba. El más bajo es el salto 1.
3. **Campos de Received**: `from`, `by`, `with`, IP entre corchetes y fecha tras el último `;`. Un Received puede ocupar varias líneas.
4. **Fecha a UTC**: RFC 5322 con offset. UTC = hora local − offset (`-0800` suma 8 h; `+0800` resta 8 h). Offset `-0000` se trata como UTC desconocida y se marca.
5. **Delta**: `UTC(n) − UTC(n−1)`. Negativo: se muestra con aviso (posible desfase de reloj).
6. **Fecha inválida**: `Hora UTC` = `FECHA INVÁLIDA: <texto>`, delta vacío, se registra en Bitácora.
7. **RFC 2047** (`=?charset?B|Q?texto?=`): charsets utf-8, iso-8859-1 y windows-1252. Encoded-words contiguas sin espacio entre ellas se unen; el espacio entre dos encoded-words se ignora. Charset desconocido: se muestra el texto crudo y se marca.
8. **Alineación DMARC**: se compara el dominio del From con el dominio de `smtp.mailfrom` (SPF) o `d=` (DKIM). Sin DNS no se conoce la política, así que se asume alineación relajada (dominio organizacional). Dominio organizacional por Public Suffix List embebida en la app. Alineado = Sí; no alineado = No; sin dato = No aplica.
9. **Varias firmas DKIM**: las dos primeras van a las filas 3 y 4. Si hay más, se registra el total en Bitácora.
10. **Varios Authentication-Results**: se usa el primero (el del receptor final). Los demás se registran en Bitácora.
11. **Tipos de IOC**: `ip` (IP de Received, Authentication-Results y `X-Originating-IP`); `domain`; `url` y `email` (solo como texto); `filename` y hashes md5, sha1, sha256 de cada adjunto decodificado en memoria.
12. **Headers únicos** (`From`, `Date`, `Subject`, `Message-ID`, `Return-Path`): si hay duplicados se usa el primero y se registra en Bitácora.
13. **Enlaces**: se extraen del cuerpo como texto, se defangean y nunca se abren ni se resuelven.

## 3. Casos límite a probar

1. Header `From` ausente: Identidades vacío, IOC no creado, Bitácora con aviso.
2. `Date` ausente o inválido: `Fecha del correo (Date)` vacío o valor crudo, Ruta sin horas.
3. `Received` duplicados o ninguno: se procesan todos; ninguno = Ruta vacía, no error.
4. `Subject` duplicado: se usa el primero (regla 12).
5. Zona horaria con nombre (`(UTC)`, `(PST)`) o sin offset: se marca.
6. IPv6 (`IPv6:2001:db8::1`): se defangea y se trata como IP.
7. IPs privadas o reservadas (10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, fc00::/7, fe80::/10): se listan en IPs con nota `IP privada o reservada`; no se marcan como fallo.
8. Archivo vacío (0 bytes): error claro, sin tabla, sin exportar.
9. Archivo que no es un correo (sin headers RFC 5322): error claro, sin tabla.
10. Headers plegados en varias líneas (Received, Authentication-Results, DKIM-Signature): se desplegan bien.
11. Asunto RFC 2047 mixto (B y Q, varios charsets, ASCII plano) y charset desconocido.
12. Varias firmas DKIM (1, 2 y 3): filas 3 y 4 correctas, total en Bitácora.
13. Valores que empiezan por `=`, `+`, `-` o `@` (ej. asunto `=HYPERLINK(...)`): en CSV se prefijan con `'`.
14. Valores con comas, comillas, saltos de línea o tabuladores: CSV válido (RFC 4180).
15. Más de 8 saltos: la Ruta amplía filas.
16. `Return-Path` vacío (`<>`): Identidades muestra `<>`, sin dominio.
17. Adjunto de gran tamaño: el hash se calcula sin escribir en disco.

## 4. Seguridad y privacidad

- El .eml se lee y procesa solo en memoria. Sin archivos temporales, sin caché, sin copia, sin historial de archivos.
- Solo se escribe en la carpeta de exportación que elige el usuario.
- Sin red: ninguna consulta DNS, RDAP, reputación ni de otro tipo. Ningún enlace se abre.
- Sanitización: `Delivered-To` y `To` se enmascaran en exportación (ej. `j***@dominio[.]com`). Un interruptor en la UI muestra el valor completo.
- CSV: celdas que empiezan por `=`, `+`, `-`, `@`, tabulador o retorno de carro llevan `'` delante.
- JSON: un solo archivo UTF-8. Forma: `{"meta": {...}, "hojas": {"Caso": [{"Campo": ..., "Valor": ...}], ...}}`. Filas fijas incluidas; campos vacíos como `""`.

## 5. Interfaz

- Ventana única, apariencia de hoja de cálculo: pestañas por hoja, cuadrícula con encabezados fijos, columnas redimensionables, filtro por columna.
- Colores por clase: AUTO gris claro, SUGERIDO amarillo suave, ONLINE gris con texto `vacío en v1`, ANALISTA blanco.
- AUTO es de solo lectura. SUGERIDO, ONLINE y ANALISTA son editables.
- Listas como desplegable; al pasar el cursor sobre un encabezado se muestra `De dónde sale`.
- Carga por arrastrar o selector de archivo. Botón `Exportar` abre selector de carpeta y escribe CSV por hoja más el JSON.
- Textos en español.
- Ligera: arranque rápido y sin dependencias de red.

## 6. Criterios de aceptación

1. Carga cualquier .eml válido y muestra las diez hojas con las columnas y el orden de la plantilla.
2. Los encabezados y textos fijos coinciden letra por letra con la plantilla.
3. Cada campo AUTO se rellena desde el .eml; ninguno queda vacío si el header existe.
4. Los Received se numeran con el más antiguo como salto 1.
5. La hora UTC de cada salto coincide con el cálculo manual del offset.
6. El delta es correcto y negativo se marca.
7. SHA-256 coincide con `Get-FileHash .\archivo.eml -Algorithm SHA256`.
8. Asunto decodificado correctamente con RFC 2047 (casos de §3).
9. Varias DKIM se muestran en filas 3 y 4 con total en Bitácora.
10. Alineación DMARC SUGERIDA usa dominio organizacional (PSL embebida).
11. Ningún valor visible o exportado tiene `.`, `@` ni `http` sin defangear (salvo texto de la plantilla).
12. Campos ONLINE y ANALISTA quedan vacíos tras cargar.
13. CSV: una celda que empieza por `=` se exporta como `'=...`.
14. Un CSV por hoja más un JSON con todo, en una carpeta elegida.
15. Monitorización de red (firewall o prueba sin conexión): cero conexiones durante carga y exportación.
16. Tras cerrar la app, no queda ningún archivo derivado del .eml en disco.
17. Archivo vacío o que no es un correo: mensaje de error y la app sigue funcionando.
18. Fecha inválida: `FECHA INVÁLIDA: <texto>`, sin fallo de la app.
19. Bitácora registra carga, cálculo y exportación con hora UTC, en orden.
20. Valores de `Delivered-To` y `To` enmascarados en exportación por defecto.

## 7. Fuera de alcance (v1)

- Consultas DNS, RDAP, reputación y cualquier red.
- Apertura de enlaces o adjuntos.
- Exportación a .xlsx o .docx.
- Hallazgos automáticos.

## 8. Dudas

1. **Caso!B4 de la plantilla** dice `2026-12-16TT23:00:00-05:00`: tiene una T de más y un offset -05:00, cuando el campo pide UTC. Asumo ISO UTC con `Z`.
2. **Textos de pista** en Autenticación (E2:E6, G2:G6) e Identidades (E2:E13): asumo que las pistas de origen se sustituyen por el valor, salvo `Por qué importa` (se conserva). Confirmar.
3. **Valores de ejemplo** en Caso (B2 a B9, B12): asumo que son solo ejemplo y se vacían. B4 sí se usa como formato.
4. **Hojas Guía y Dropdown options**: asumo que no se exportan.
5. **Rangos de validación** de la plantilla son cortos: DNS y IOCs 20 filas, Dominios 10, Hallazgos 15. Asumo que la app los amplía.
6. **Más de 8 saltos** en Ruta: asumo que se amplían filas.
7. **Tecnología de UI** (webview o nativa): afecta ligereza y el aspecto de hoja de cálculo. No se fija aquí.
8. **Tamaño máximo** del .eml y de adjuntos a hashear: no definido.
9. **Enmascarado** de `Delivered-To` y `To` por defecto: asumo sí, con interruptor.
10. **Política DMARC sin DNS**: asumo alineación relajada.
11. **https**: asumo `hxxps`, no pedido explícitamente.
12. **Validación en Autenticación B2:C6**: la lista se aplica a Mi verificación (C), no a Resultado del receptor (B, AUTO). Asumo eso.
