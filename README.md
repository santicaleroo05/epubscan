# Analizador EPUB · epubscan

**Comprueba si un libro electrónico descargado (.epub) es seguro antes de abrirlo en tu Mac o enviarlo a tu lector.**
Lo arrastras sobre un icono del Dock y te responde con un color:

| | Significado |
|---|---|
| 🟢 **Sin señales de peligro** | No se ha encontrado nada sospechoso. |
| 🟡 **Revisar** | Algo raro pero probablemente inofensivo. Lee el motivo. |
| 🔴 **NO ABRIR** | Contiene algo peligroso, se hace pasar por un libro o no se ha podido comprobar. |

[English version below](#english)

---

## ¿Qué detecta?

- **Disfraces**: archivos que se hacen pasar por libros pero son otra cosa — aplicaciones (`libro.epub.app`), instaladores (`.pkg`, `.dmg`), scripts (`.command`), ZIPs con programas dentro, archivos marcados como ejecutables, nombres con caracteres invisibles que esconden la extensión real, descargas sin terminar.
- **Código dentro del libro**: JavaScript, iframes, formularios, `<noscript>`, XSLT, SVG con scripts, manejadores `on…=` y enlaces `javascript:` (Apple Books sí ejecuta JavaScript en los EPUB).
- **Trucos de ZIP**: rutas que intentan salir de la carpeta (`../`), enlaces simbólicos, bombas ZIP, datos escondidos delante del ZIP, cabeceras que mienten sobre su tamaño, entradas corruptas.
- **Trucos de XML**: entidades (`<!ENTITY>`, ataques "billion laughs" y XXE) y DTD externas no estándar.
- **Rastreo**: imágenes, estilos o fuentes que se cargan solos desde internet al abrir el libro.
- **Archivos disfrazados dentro del libro**: un `.jpg` que en realidad es un programa, extensiones peligrosas, tipos desconocidos.
- **Libros dentro de libros**: los analiza también.

### Cómo funciona (y por qué es seguro usarlo)

- **Nunca ejecuta, descomprime ni abre** el libro: lo lee en memoria, con límites de tamaño y tiempo.
- **Nunca se conecta a internet** ni envía tus archivos a ningún sitio.
- **Nunca borra ni mueve nada**: tú decides qué hacer con el archivo.
- **Ante la duda, 🔴**: si algo falla o tarda demasiado, el resultado es "no abrir", nunca verde.
- Sólo usa la biblioteca estándar de Python: **sin dependencias de terceros**.

> ⚠️ 🟢 significa "sin señales de peligro", **no una garantía**. Ningún analizador puede detectar fallos de seguridad todavía desconocidos en imágenes o fuentes. Mantén macOS actualizado.

## Instalación (macOS)

1. **Python 3.10 o superior.** Comprueba si lo tienes abriendo Terminal y escribiendo `python3 --version`. Si no, instálalo desde [python.org](https://www.python.org/downloads/macos/) (o con Homebrew: `brew install python`).
2. **Descarga este proyecto**: botón verde **Code → Download ZIP** y descomprímelo (o `git clone`).
3. **Crea la app**: en Terminal, entra en la carpeta y ejecuta:
   ```bash
   cd ~/Downloads/epubscan-main      # o donde lo hayas descomprimido
   bash app/build.sh
   ```
   (También funciona `./app/build.sh`.) Se crea **Analizador EPUB** en la carpeta *Aplicaciones* de tu usuario (`~/Applications`).
4. Abre esa carpeta (en Finder: **⌘⇧H → Aplicaciones**) y **arrastra la app al Dock**.

La primera vez, macOS puede pedir permiso para acceder a *Descargas* o *Documentos*: acéptalo para que pueda leer los libros.

## Uso

- **Arrastra** uno o varios libros (o una carpeta) sobre el icono del Dock.
- Pulsa **Ver informe** para el detalle completo (los informes se guardan en `~/Library/Logs/Analizador EPUB`).
- Si sale 🟡, lee el motivo; si no lo entiendes, no lo abras ni lo envíes a tu lector.

### Desde la Terminal

```bash
python3 -I analizar.py ~/Downloads/libro.epub
python3 -I analizar.py ~/Libros            # analiza todos los .epub de una carpeta
python3 -I analizar.py --json libro.epub    # salida en JSON
```

Código de salida: `0` todo 🟢, `1` algún 🟡, `2` algún 🔴.

## Pruebas

```bash
python3 -I -m unittest discover -s tests -t .
```

Opcional: probar con tu propia biblioteca (sólo lee los libros) para ver si hay falsas alarmas:

```bash
EPUBSCAN_BIBLIOTECA=~/Libros python3 -I -m unittest discover -s tests -t . -p test_biblioteca.py
```

## Limitaciones

- Sólo analiza **EPUB** por dentro. Otros formatos (PDF, MOBI) sólo se identifican.
- No detecta fallos desconocidos en los decodificadores de imágenes o fuentes.
- Puede dar falsas alarmas en libros raros (por ejemplo, un EPUB3 interactivo con scripts legítimos sale 🔴).
- Los mensajes están en español.

¿Una falsa alarma o un archivo peligroso que se le escapa? Abre un *issue* (sin adjuntar libros con derechos de autor). Si pegas un informe, **borra antes la línea «Descargado de:»**, que contiene la dirección desde la que descargaste el archivo.

## Licencia

[MIT](LICENSE)

---

<a id="english"></a>
# English

**Check whether a downloaded e-book (.epub) is safe before opening it on your Mac or sending it to your e-reader.** Drag it onto a Dock icon and get a colour:
🟢 *no signs of danger* · 🟡 *review* (something odd, probably harmless — read the reason) · 🔴 *do not open* (dangerous, disguised, or could not be verified).

**What it detects:** disguised files (`book.epub.app`, installers, `.command` scripts, ZIPs containing programs, executable-flagged files, invisible bidi characters hiding the real extension, unfinished downloads); JavaScript and active content inside the book (scripts, iframes, forms, `<noscript>`, XSLT, SVG scripts, `on…=` handlers, `javascript:` links); ZIP tricks (path traversal, symlinks, zip bombs, prepended data, lying headers, corrupt entries); XML entity attacks (billion laughs, XXE) and non-standard external DTDs; remote resources loaded automatically (tracking); disguised files inside the book; nested books.

**Design:** never executes, extracts or opens the book (bounded in-memory reads); never touches the network; never deletes or moves files; fails closed (any error or timeout → 🔴); Python standard library only, no third-party dependencies.

> ⚠️ 🟢 means "no signs of danger", **not a guarantee**: unknown vulnerabilities in image or font decoders cannot be detected. Keep macOS up to date.

**Install (macOS):** Python 3.10+ ([python.org](https://www.python.org/downloads/macos/) or `brew install python`) → download this repo (**Code → Download ZIP**) → in Terminal run `bash app/build.sh` inside the folder → drag **Analizador EPUB** from `~/Applications` to the Dock. Reports are saved in `~/Library/Logs/Analizador EPUB`.

**Command line:** `python3 -I analizar.py book.epub` (or a folder; `--json` for JSON). Exit code `0` all 🟢, `1` some 🟡, `2` some 🔴.

**Tests:** `python3 -I -m unittest discover -s tests -t .` — optional real-library check: `EPUBSCAN_BIBLIOTECA=~/Books python3 -I -m unittest discover -s tests -t . -p test_biblioteca.py`.

**Limitations:** only EPUB is analysed in depth (PDF/MOBI are just identified); unknown decoder exploits are out of scope; unusual books may raise false alarms (e.g. interactive EPUB3 with legitimate scripts → 🔴); user-facing messages are in Spanish.

False alarm or a dangerous file that slipped through? Please open an issue (don't attach copyrighted books). If you paste a report, **remove the "Descargado de:" line first** — it contains the address you downloaded the file from.

License: [MIT](LICENSE).
