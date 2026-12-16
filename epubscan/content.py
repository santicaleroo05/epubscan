"""Escaneo del contenido de cada entrada de un libro (en memoria, sin extraer nada)."""
import codecs
import pyexpat
import re
import posixpath
import unicodedata
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit

from . import xmlsafe
from .model import Level, Report
from .sniff import EXECUTABLE_KINDS, KIND_DESCRIPTION, identify

DANGEROUS_EXT = {
    ".exe", ".dll", ".com", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".hta", ".lnk", ".jar", ".class", ".app", ".command",
    ".sh", ".bash", ".zsh", ".py", ".pl", ".rb", ".scpt", ".applescript", ".workflow",
    ".pkg", ".mpkg", ".dmg", ".dylib", ".so", ".docm", ".xlsm", ".pptm", ".zip",
    ".rar", ".7z", ".swf",
}
BENIGN_EXT = {
    ".xhtml", ".html", ".htm", ".xml", ".opf", ".ncx", ".css", ".xpgt", ".png", ".jpg",
    ".jpeg", ".gif", ".webp", ".svg", ".bmp", ".ttf", ".otf", ".woff", ".woff2", ".txt",
    ".smil", ".mp3", ".m4a", ".mp4", ".pls",
}
LEFTOVER_NAMES = {
    ".DS_Store", "Thumbs.db", "iTunesMetadata.plist", "calibre_bookmarks.txt",
    "com.apple.ibooks.display-options.xml",
}

MARKUP_EXT = {".xhtml", ".html", ".htm", ".svg", ".xml", ".opf", ".ncx", ".smil"}
# Media-types del OPF que un lector interpreta como marcado, diga lo que diga la extensión.
MARKUP_MEDIA_TYPES = {
    "application/xhtml+xml", "text/html", "image/svg+xml", "application/xml", "text/xml",
    "application/smil+xml", "application/x-dtbncx+xml",
}
XSLT_NS = "http://www.w3.org/1999/XSL/Transform"
_EXPECTED_KINDS = {
    ".jpg": {"jpeg"}, ".jpeg": {"jpeg"}, ".png": {"png"}, ".gif": {"gif"},
    ".webp": {"webp"}, ".bmp": {"bmp"}, ".ttf": {"ttf", "otf"}, ".otf": {"ttf", "otf"},
    ".woff": {"woff"}, ".woff2": {"woff2"},
}
_EMBED_TAGS = {"iframe", "frame", "frameset", "embed", "object", "applet", "form", "portal"}
_AUTO_SRC_TAGS = {"img", "image", "audio", "video", "source", "track", "input"}
_URL_ATTRS = {"href", "src", "action", "data", "formaction"}

_MESSAGES = {
    "JAVASCRIPT": "Contiene código JavaScript, que un libro normal no necesita",
    "SCRIPT_INERTE": "Menciona un script que no existe dentro del libro (resto inofensivo de la tienda)",
    "CONTENIDO_EMBEBIDO": "Contiene contenido incrustado (marcos, formularios u objetos), que un libro normal no necesita",
    "TIPO_NO_COINCIDE": "El contenido no coincide con lo que dice su extensión",
    "IMAGEN_ANOMALA": "La imagen tiene un tamaño anómalo",
    "TIPO_DESCONOCIDO": "Tipo de archivo desconocido en un libro",
    "CONTENIDO_NO_ANALIZABLE": "No se pudo analizar el contenido de este archivo",
}

_CSS_COMMENT = re.compile(r"/\*.*?(?:\*/|\Z)", re.S)
_CSS_JS = re.compile(
    r"expression\s*\(|javascript\s*:|vbscript\s*:|(?<![\w-])behavior\s*:|-moz-binding", re.I)
_CSS_URL = re.compile(r"url\(\s*(?:['\"]\s*)?((?:https?:)?//[^'\")\s]*)", re.I)
_CSS_IMPORT = re.compile(r"@import\s*['\"]\s*((?:https?:)?//[^'\")\s;]*)", re.I)
_REFRESH_URL = re.compile(r"[\s\d.]*[;,]?\s*(?:url\s*=\s*)?['\"]?(.*)", re.I | re.S)
# Red de seguridad sobre el texto en bruto (lineales: ninguna clase cruza otro '<').
_RAW_SCRIPT = re.compile(r"<\s*(?:[\w.-]+:)?script\b", re.I)
_RAW_NOSCRIPT = re.compile(r"<\s*(?:[\w.-]+:)?noscript\b", re.I)
_NOSCRIPT_MSG = "Contiene una sección <noscript>, técnica usada para esconder código"
_RAW_ENTITY = re.compile(r"<!ENTITY", re.I)
_RAW_SUBSET = re.compile(r"<!DOCTYPE[^>\[<]*\[", re.I)
_PI_TYPE = re.compile(r"""\btype\s*=\s*["']([^"']*)""", re.I)
_PI_HREF = re.compile(r"""\bhref\s*=\s*["']([^"']*)""", re.I)


def _clean(value: str) -> str:
    return "".join(
        c for c in value
        if not c.isspace() and unicodedata.category(c) not in ("Cc", "Cf")
    ).lower()


def _is_remote(value: str) -> bool:
    return value.startswith(("http://", "https://", "//"))


def _host(url: str) -> str:
    try:
        return urlsplit(url).hostname or "dominio desconocido"
    except ValueError:
        return "dominio desconocido"


class _Collector:
    def __init__(self, name: str, names=None):
        self.name = name
        self.names = names
        self.codes = {}
        self.hosts = {}
        self._script = None
        self._inert_seen = False
        self._base_seen = False
        self._folded = None
        self.scripts = 0  # <script> vistos por los analizadores (para la red de seguridad)

    def _inert(self, src, text) -> bool:
        """True si es un <script src> local, ausente del libro y sin código propio."""
        if self.names is None or src is None or text.strip():
            return False
        value = "".join(c for c in src if not unicodedata.category(c) in ("Cc", "Cf")).strip()
        if not value or value.startswith(("/", "\\")) or "\\" in value:
            return False
        try:
            if urlsplit(value).scheme or _clean(value).startswith(("//", "javascript:", "data:")):
                return False
        except ValueError:
            return False
        value = value.split("#", 1)[0].split("?", 1)[0]
        if not value:
            return False
        decoded = unquote(value)
        if (not decoded or decoded.startswith(("/", "\\")) or "\\" in decoded
                or any(unicodedata.category(c) == "Cc" for c in decoded)):
            return False
        base = posixpath.dirname(unicodedata.normalize("NFC", self.name))
        path = posixpath.normpath(posixpath.join(base, decoded))
        if path == ".." or path.startswith("../") or path.startswith("/"):
            return False
        if self._folded is None:
            self._folded = {unicodedata.normalize("NFC", n).casefold() for n in self.names}
        return unicodedata.normalize("NFC", path).casefold() not in self._folded

    def script_start(self, src):
        self.scripts += 1
        if self._script is not None:
            self.flag(Level.RED, "JAVASCRIPT")
        self._script = (src, [])

    def script_data(self, text):
        if self._script is not None:
            self._script[1].append(text)

    def script_end(self):
        if self._script is None:
            return
        src, text = self._script
        self._script = None
        if self._inert(src, "".join(text)):
            self._inert_seen = True
        else:
            self.flag(Level.RED, "JAVASCRIPT")

    def script_finish(self):
        """Un <script> sin cerrar al terminar el documento no se da por inerte."""
        if self._script is not None:
            self._script = None
            self.flag(Level.RED, "JAVASCRIPT")

    def flag(self, level, code, message=None):
        if code not in self.codes:
            self.codes[code] = (level, message or _MESSAGES[code])

    def pi(self, target: str, data: str):
        """<?xml-stylesheet?> que apunta a una hoja XSLT: es un programa (transforma el libro)."""
        if target.strip().lower() != "xml-stylesheet":
            return
        kind = _PI_TYPE.search(data)
        href = _PI_HREF.search(data)
        if (kind and "xsl" in kind.group(1).lower()) or (
                href and href.group(1).strip().lower().endswith((".xsl", ".xslt"))):
            self.flag(Level.RED, "JAVASCRIPT")

    def remote(self, url: str):
        self.hosts.setdefault(_host(url), None)

    def css(self, text: str):
        text = _CSS_COMMENT.sub(" ", text)
        if _CSS_JS.search(text):
            self.flag(Level.RED, "JAVASCRIPT")
        for rx in (_CSS_URL, _CSS_IMPORT):
            for m in rx.finditer(text):
                self.remote(m.group(1))

    def emit(self, report: Report):
        if self._inert_seen:
            # Con <base> o xml:base la ruta real del script es otra: no se da por inerte.
            if self._base_seen:
                self.flag(Level.RED, "JAVASCRIPT")
            else:
                self.flag(Level.YELLOW, "SCRIPT_INERTE")
        for code, (level, message) in self.codes.items():
            report.add(level, code, message, self.name)
        if self.hosts:
            hosts = list(self.hosts)
            shown = ", ".join(hosts[:5])
            if len(hosts) > 5:
                shown += f" y {len(hosts) - 5} más"
            report.add(Level.YELLOW, "RECURSO_REMOTO",
                       f"Carga contenido de internet automáticamente desde: {shown}", self.name)


_JS_SCHEMES = ("javascript:", "vbscript:", "data:text/html", "data:image/svg+xml",
               "data:application/xhtml+xml")
_ANIM_TAGS = {"set", "animate", "animatetransform", "animatemotion"}
_ANIM_ATTRS = ("to", "values", "from", "by")


def _element(col: _Collector, tag: str, attrs) -> None:
    """Reglas de elemento compartidas por el análisis HTML y el de XML."""
    local = tag.rsplit(":", 1)[-1].lower()
    if local in _EMBED_TAGS:
        col.flag(Level.RED, "CONTENIDO_EMBEBIDO")
    attr = {}
    for name, value in attrs:
        aname = name.rsplit(":", 1)[-1].lower()
        value = value or ""
        attr.setdefault(aname, value)
        if aname.startswith("on"):
            col.flag(Level.RED, "JAVASCRIPT")
        if aname in _URL_ATTRS and _clean(value).startswith(_JS_SCHEMES):
            col.flag(Level.RED, "JAVASCRIPT")
        if aname == "style":
            col.css(value)
        if value.strip() == XSLT_NS:
            col.flag(Level.RED, "JAVASCRIPT")
    if local == "noscript":
        col.flag(Level.RED, "CONTENIDO_EMBEBIDO", _NOSCRIPT_MSG)
    if local == "base":
        col._base_seen = True
    if any(n.lower() == "xml:base" for n, _ in attrs):
        col._base_seen = True
    if local == "script":
        # Sólo cuenta un único `src` sin prefijo; cualquier href (svg) o src extra -> no inerte.
        src_names = [n for n, _ in attrs if n.rsplit(":", 1)[-1].lower() == "src"]
        plain = [v or "" for n, v in attrs if n.lower() == "src"]
        decoy = (len(src_names) != 1 or len(plain) != 1
                 or any(n.rsplit(":", 1)[-1].lower() == "href" for n, _ in attrs))
        col.script_start(None if decoy else plain[0])
    if local in _ANIM_TAGS:
        for a in _ANIM_ATTRS:
            if "javascript:" in _clean(attr.get(a, "")):
                col.flag(Level.RED, "JAVASCRIPT")
    auto = []
    if local in _AUTO_SRC_TAGS and "src" in attr:
        auto.append(attr["src"])
    for a in ("poster", "background"):
        if a in attr:
            auto.append(attr[a])
    if "srcset" in attr:
        auto.extend(c.strip().split(None, 1)[0] for c in attr["srcset"].split(",") if c.strip())
    if local in ("link", "image", "base", "use") and "href" in attr:
        auto.append(attr["href"])
    if local == "meta" and attr.get("http-equiv", "").strip().lower() == "refresh":
        m = _REFRESH_URL.match(attr.get("content", ""))
        if m and m.group(1).strip():
            url = m.group(1).strip()
            if _clean(url).startswith(_JS_SCHEMES):
                col.flag(Level.RED, "JAVASCRIPT")
            auto.append(url)
    for url in auto:
        cleaned = _clean(url)
        if _is_remote(cleaned):
            col.remote(cleaned)


class _Scanner(HTMLParser):
    def __init__(self, col: _Collector):
        super().__init__(convert_charrefs=True)
        self.col = col
        self._style = False
        self._style_buf = []

    def handle_starttag(self, tag, attrs):
        if tag.rsplit(":", 1)[-1].lower() == "style":
            self._style = True
        _element(self.col, tag, attrs)

    def handle_endtag(self, tag):
        if tag.rsplit(":", 1)[-1].lower() == "script":
            self.col.script_end()
        if tag.rsplit(":", 1)[-1].lower() == "style" and self._style:
            self._style = False
            self.col.css("".join(self._style_buf))
            self._style_buf = []

    def handle_pi(self, data):
        parts = data.rstrip("?").split(None, 1)
        if parts:
            self.col.pi(parts[0], parts[1] if len(parts) > 1 else "")

    def handle_data(self, data):
        self.col.script_data(data)
        if self._style:
            self._style_buf.append(data)

    def finish(self):
        self.close()
        self.col.script_finish()
        if self._style_buf:
            self.col.css("".join(self._style_buf))


class _Stop(Exception):
    pass


def _scan_expat(col: _Collector, data: bytes) -> None:
    """Recorre el documento como XML (como lo vería un lector); ignora errores de sintaxis."""
    style = []
    depth = [0]

    def start(name, attrs):
        if name.rsplit(":", 1)[-1].lower() == "style":
            depth[0] += 1
        _element(col, name, list(attrs.items()))

    def end(name):
        if name.rsplit(":", 1)[-1].lower() == "script":
            col.script_end()
        if name.rsplit(":", 1)[-1].lower() == "style" and depth[0]:
            depth[0] -= 1
            if not depth[0]:
                col.css("".join(style))
                style.clear()

    def chars(text):
        col.script_data(text)
        if depth[0]:
            style.append(text)

    def stop(*args):
        raise _Stop

    try:
        parser = pyexpat.ParserCreate()
        parser.SetParamEntityParsing(pyexpat.XML_PARAM_ENTITY_PARSING_NEVER)
        parser.StartElementHandler = start
        parser.EndElementHandler = end
        parser.CharacterDataHandler = chars
        parser.ProcessingInstructionHandler = col.pi
        parser.EntityDeclHandler = stop
        parser.ExternalEntityRefHandler = lambda *a: 0
        parser.Parse(xmlsafe._strip(data), True)
    except _Stop:
        pass
    except (MemoryError, RecursionError):
        raise
    except Exception:
        pass
    col.script_finish()


_XML_ENC = re.compile(rb"^\s*<\?xml[^>]*?encoding\s*=\s*['\"]([A-Za-z0-9._:-]+)", re.I)


def _decode(data: bytes) -> str:
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig", errors="replace")
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return data.decode("utf-32", errors="replace")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    m = _XML_ENC.match(data[:200])
    if m:
        try:
            enc = codecs.lookup(m.group(1).decode("ascii")).name
            if not enc.startswith(("utf-16", "utf-32")):
                return data.decode(enc, errors="replace")
        except (LookupError, ValueError):
            pass
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def _png_gif_dims(kind, data):
    if kind == "png" and len(data) >= 24:
        return int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")
    if kind == "gif" and len(data) >= 10:
        return int.from_bytes(data[6:8], "little"), int.from_bytes(data[8:10], "little")
    return None


def _markup_scan(name, data, col, report):
    found = xmlsafe.scan_xml(data, name)
    for f in found:
        report.add(f.level, f.code, f.message, name)
    seen = {f.code for f in found}
    text = None
    scanner = _Scanner(col)
    try:
        text = _decode(data)
        if "\x00" in text:
            col.flag(Level.YELLOW, "CONTENIDO_NO_ANALIZABLE")
        scanner.feed(text)
        scanner.finish()
    except (MemoryError, RecursionError):
        raise
    except Exception:
        col.flag(Level.YELLOW, "CONTENIDO_NO_ANALIZABLE")
    html_scripts = col.scripts
    _scan_expat(col, data)
    expat_scripts = col.scripts - html_scripts
    if text is None:
        return
    # Red de seguridad: lo que expat no sabe decodificar (Shift_JIS, EUC-JP…) o lo que un
    # truco de sintaxis esconde a ambos analizadores sigue estando en el texto.
    for code, rx in (("XML_ENTIDAD", _RAW_ENTITY), ("XML_SUBCONJUNTO", _RAW_SUBSET)):
        if code not in seen and rx.search(text):
            report.add(Level.RED, code, xmlsafe._MESSAGES[code], name)
    if _RAW_NOSCRIPT.search(text):
        col.flag(Level.RED, "CONTENIDO_EMBEBIDO", _NOSCRIPT_MSG)
    raw_scripts = sum(1 for _ in _RAW_SCRIPT.finditer(text))
    if raw_scripts > max(html_scripts, expat_scripts):
        col.flag(Level.RED, "JAVASCRIPT")


_BOMS = (b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")


def _is_markup(ext, kind, data, media_type):
    if ext in MARKUP_EXT or kind in ("xml", "html") or (kind == "text" and b"<" in data):
        return True
    if data.startswith(_BOMS):
        return True
    if media_type:
        mt = media_type.split(";", 1)[0].strip().lower()
        return mt in MARKUP_MEDIA_TYPES or mt.endswith(("+xml", "/xml"))
    return False


def _strip_trailing(base: str) -> str:
    """Quita espacios, puntos y marcas invisibles finales para decidir la extensión."""
    end = len(base)
    while end and (base[end - 1] == "." or base[end - 1].isspace()
                   or unicodedata.category(base[end - 1]) in ("Cf", "Cc")):
        end -= 1
    return base[:end] or base


def scan_entry(name: str, data: bytes, report: Report, *, obfuscated: bool = False,
               names: frozenset | None = None, media_type: str | None = None) -> None:
    base = name.rsplit("/", 1)[-1]
    if base in LEFTOVER_NAMES:
        return
    base = _strip_trailing(base)
    dot = base.rfind(".")
    ext = base[dot:].lower() if dot >= 0 else ""
    col = _Collector(name, names)

    kind = identify(data[:4096], data[-512:] if len(data) >= 512 else b"")
    if kind in EXECUTABLE_KINDS:
        col.flag(Level.RED, "EJECUTABLE_DISFRAZADO",
                 f"Parece {KIND_DESCRIPTION[kind]} aunque se presenta como otro tipo de archivo")
    elif kind == "zip":
        col.flag(Level.RED, "ARCHIVO_PELIGROSO", f"Contiene un archivo peligroso: {name}")
    if ext in DANGEROUS_EXT:
        col.flag(Level.RED, "ARCHIVO_PELIGROSO", f"Contiene un archivo peligroso: {name}")
    elif ext not in BENIGN_EXT and base != "mimetype":
        col.flag(Level.YELLOW, "TIPO_DESCONOCIDO", f"Tipo de archivo desconocido en un libro: {name}")

    if ext in DANGEROUS_EXT or kind in EXECUTABLE_KINDS or kind == "zip":
        col.emit(report)
        return

    # El marcado se decide por extensión, por contenido y por el media-type del OPF.
    if ext == ".css":
        col.css(_decode(data))
    if _is_markup(ext, kind, data, media_type):
        _markup_scan(name, data, col, report)
    if ext in _EXPECTED_KINDS:
        if not obfuscated and kind not in _EXPECTED_KINDS[ext]:
            col.flag(Level.YELLOW, "TIPO_NO_COINCIDE",
                     f"El contenido parece {KIND_DESCRIPTION.get(kind, kind)}, no lo que dice su extensión")
        dims = _png_gif_dims(kind, data)
        if dims and any(d == 0 or d > 20000 for d in dims):
            col.flag(Level.YELLOW, "IMAGEN_ANOMALA")
    col.emit(report)
