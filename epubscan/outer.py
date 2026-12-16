"""Punto de entrada por archivo: identificación, disfraces, timeout y origen."""
import os
import re
import signal
import subprocess
import threading
import time
import unicodedata

from . import epub, zipcheck
from .content import DANGEROUS_EXT
from .limits import Limits
from .model import Finding, Level, Report
from .sniff import EXECUTABLE_KINDS, KIND_DESCRIPTION, identify, sniff_file

BUNDLE_EXT = zipcheck.BUNDLE_EXT
DOWNLOAD_EXT = (".crdownload", ".download", ".part")
# Extensiones de archivos sueltos que no son libros y que macOS abre o ejecuta.
OUTER_DANGEROUS_EXT = {
    ".terminal", ".tool", ".fileloc", ".inetloc", ".webloc", ".url", ".mobileconfig", ".iso",
    ".img", ".sparseimage", ".cdr", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".xip", ".prefpane",
    ".osax", ".kext", ".scpt", ".rar", ".7z",
}
_PROGRAM_EXT = (DANGEROUS_EXT - {".zip"}) | OUTER_DANGEROUS_EXT
# Marcas de dirección (bidi) que dan la vuelta al texto y esconden la extensión real.
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]")
_DOUBLE_EXT = re.compile(r"\.epub\.[^.]+$", re.IGNORECASE)
_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
_MAX_LISTED = 5
_NO_PROGRAMA = "Esto no es un libro: es un archivo marcado como programa ejecutable"
_NO_VERIFICADO = "No se ha podido comprobar este archivo. Por seguridad, no lo abras."


class _Timeout(BaseException):
    # BaseException: ningún `except Exception` interno puede tragarse el timeout.
    pass


def _strip_name(name):
    """Nombre sin los espacios, puntos y marcas invisibles finales (macOS/Windows los ignoran)."""
    end = len(name)
    while end and (name[end - 1] == "." or name[end - 1].isspace()
                   or unicodedata.category(name[end - 1]) in ("Cf", "Cc")):
        end -= 1
    return name[:end]


def _is_bundle_dir(path):
    if path.lower().rstrip("/").endswith(BUNDLE_EXT):
        return True
    return os.path.isfile(os.path.join(path, "Contents", "Info.plist"))


def read_origin(path: str) -> list[str]:
    try:
        if not os.path.isfile(path):
            return []
        proc = subprocess.run(
            ["/usr/bin/mdls", "-raw", "-name", "kMDItemWhereFroms", path],
            timeout=5,
            capture_output=True,
        )
        if proc.returncode != 0:
            return []
        text = proc.stdout.decode("utf-8", errors="replace")
        return [m.replace('\\"', '"').replace("\\\\", "\\") for m in _QUOTED.findall(text)]
    except Exception:
        return []


def collect(paths: list[str], errors: list[str] | None = None) -> list[str]:
    """Libros a analizar. Las carpetas que no se pueden leer se añaden a `errors`."""
    out = []

    def unreadable(exc):
        if errors is not None:
            errors.append(exc.filename if exc.filename else str(exc))

    for p in paths:
        if not os.path.isdir(p) or os.path.islink(p) or _is_bundle_dir(p):
            out.append(p)
            continue
        for root, dirs, files in os.walk(p, onerror=unreadable, followlinks=False):
            dirs[:] = sorted(d for d in dirs if not d.startswith("."))
            entries = []
            keep = []
            for d in dirs:
                if _is_bundle_dir(os.path.join(root, d)):
                    entries.append(d)
                else:
                    keep.append(d)
            dirs[:] = keep
            for f in files:
                low = _strip_name(f).lower()
                if f.startswith("._"):
                    continue
                if low.endswith(".epub") or ".epub." in low:
                    entries.append(f)
            out.extend(os.path.join(root, e) for e in sorted(entries))
    return out


def _listing(names):
    shown = ", ".join(names[:_MAX_LISTED])
    if len(names) > _MAX_LISTED:
        shown += f" y {len(names) - _MAX_LISTED} más"
    return shown


def _ext(base):
    i = base.rfind(".")
    return base[i:].lower() if i >= 0 else ""


def _has_epub_mimetype(zf, limits):
    infos = zf.infolist()
    first = infos[0] if infos else None
    if not first or first.filename != "mimetype" or first.flag_bits & 1 or first.file_size > 64:
        return False
    try:
        return zipcheck.read_entry(zf, first, limits, [limits.chunk]) == b"application/epub+zip"
    except Exception:
        return False


def _scan_plain_zip(path, report, limits):
    """ZIP sin extensión .epub: libro disfrazado o archivo comprimido con programas."""
    zf = zipcheck.open_zip(path, report, limits)
    if zf is None:
        return
    with zf:
        if _has_epub_mimetype(zf, limits):
            is_book = True
        else:
            is_book = False
            readable = zipcheck.check_structure(zf, path, report, limits, epub=False)
            bad = [i.filename for i in zf.infolist() if zipcheck.suspicious_name(i.filename)]
            if not bad:
                budget = [limits.max_total_bytes]
                for i in readable:
                    data = zipcheck.read_entry(zf, i, limits, budget)
                    tail = data[-512:] if len(data) >= 512 else b""
                    if identify(data[:4096], tail) in EXECUTABLE_KINDS:
                        bad.append(i.filename)
            if bad:
                report.add(
                    Level.RED,
                    "ZIP_CON_PROGRAMA",
                    "Es un ZIP que lleva programas dentro, no un libro: " + _listing(bad),
                )
            else:
                report.add(Level.YELLOW, "NO_ES_EPUB", "Es un ZIP, no un libro")
    if is_book:
        report.kind = "epub"
        epub.scan_epub(path, report, limits)


def _explain_unreadable(report):
    for n, f in enumerate(report.findings):
        if f.code == "ZIP_ILEGIBLE":
            report.findings[n] = Finding(
                f.level,
                f.code,
                "No se pudo leer el archivo como un libro. Puede estar dañado o "
                "incompleto. ¿Ha terminado la descarga?",
                f.path,
            )


def _scan_by_name_and_content(real, name, report, limits):
    lower = _strip_name(name).lower()
    if lower.endswith(DOWNLOAD_EXT):
        report.kind = "descarga"
        report.add(
            Level.RED,
            "DESCARGA_INCOMPLETA",
            "La descarga no ha terminado. Espera a que acabe y vuelve a analizarlo.",
        )
        return
    if _BIDI.search(name):
        report.add(
            Level.RED,
            "NOMBRE_ENGAÑOSO",
            "El nombre tiene caracteres invisibles que dan la vuelta al texto y pueden "
            "esconder su extensión real. No lo abras.",
        )
    if _DOUBLE_EXT.search(lower) and not lower.endswith(".epub"):
        report.kind = "doble_extension"
        report.add(
            Level.RED,
            "DOBLE_EXTENSION",
            f"Se hace pasar por libro: su extensión real es {_ext(lower)}",
        )
        return
    if os.path.isdir(real):
        if _is_bundle_dir(real):
            report.kind = "app"
            report.add(
                Level.RED, "APLICACION", "Esto no es un libro: es una aplicación de Mac"
            )
        else:
            report.kind = "carpeta"
            report.add(
                Level.YELLOW,
                "NO_ES_EPUB",
                "Es una carpeta, no un archivo; no se ha analizado",
            )
        return
    ext = _ext(lower)
    if ext in _PROGRAM_EXT:
        report.kind = "programa"
        report.add(
            Level.RED,
            "NO_ES_UN_LIBRO",
            f"Esto no es un libro: es un programa o instalador ({ext})",
        )
        return
    if os.path.getsize(real) == 0:
        report.kind = "vacio"
        report.add(Level.RED, "VACIO", "El archivo está vacío (0 bytes). Quizá la descarga falló.")
        return
    is_epub = lower.endswith(".epub")
    kind = sniff_file(real)
    if kind in EXECUTABLE_KINDS:
        report.kind = "programa"
        report.add(
            Level.RED,
            "NO_ES_UN_LIBRO",
            f"Esto no es un libro: es {KIND_DESCRIPTION[kind]}",
        )
    elif kind == "zip":
        if is_epub:
            report.kind = "epub"
            epub.scan_epub(real, report, limits)
            _explain_unreadable(report)
        else:
            report.kind = "zip"
            _scan_plain_zip(real, report, limits)
    elif os.path.isfile(real) and os.stat(real).st_mode & 0o111:
        report.kind = "programa"
        report.add(Level.RED, "NO_ES_UN_LIBRO", _NO_PROGRAMA)
    elif kind in ("pdf", "mobi"):
        report.kind = kind
        report.add(
            Level.YELLOW,
            "NO_ES_EPUB",
            f"Es un {kind.upper()}, este analizador sólo revisa EPUB por dentro",
        )
    elif is_epub:
        report.kind = "desconocido"
        report.add(
            Level.RED,
            "NO_ES_UN_LIBRO",
            f"Esto no es un libro: es {KIND_DESCRIPTION.get(kind, KIND_DESCRIPTION['unknown'])}",
        )
    else:
        report.kind = "desconocido"
        report.add(
            Level.YELLOW,
            "NO_ES_EPUB",
            f"No es un EPUB: es {KIND_DESCRIPTION.get(kind, KIND_DESCRIPTION['unknown'])}",
        )


def scan_path(path: str, limits: Limits = Limits()) -> Report:
    report = Report(path, "desconocido", [])
    if not os.path.lexists(path):
        report.add(Level.RED, "NO_ENCONTRADO",
                   "No se encuentra este archivo (¿se ha movido o borrado?). No se ha podido comprobar.")
        return report
    failed = None
    use_alarm = threading.current_thread() is threading.main_thread() and limits.timeout_s > 0
    old = prev_alarm = None
    started = time.monotonic()
    try:
        try:
            if use_alarm:

                def _handler(signum, frame):
                    raise _Timeout()

                old = signal.signal(signal.SIGALRM, _handler)
                prev_alarm = signal.alarm(limits.timeout_s)
            real = os.path.realpath(path)
            name = os.path.basename(path.rstrip("/")) or path
            _scan_by_name_and_content(real, name, report, limits)
            if os.path.isfile(real):
                report.origin = read_origin(real)
        finally:
            if use_alarm:
                try:
                    signal.alarm(0)
                finally:
                    signal.signal(signal.SIGALRM, signal.SIG_DFL if old is None else old)
                    if prev_alarm:
                        left = prev_alarm - int(time.monotonic() - started)
                        signal.alarm(max(1, left))
    except _Timeout:
        failed = " (tiempo agotado)"
    except Exception:
        failed = ""
    if failed is not None:
        report.add(Level.RED, "NO_VERIFICADO", _NO_VERIFICADO + failed)
    return report
