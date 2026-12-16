"""Estructura del ZIP y lectura acotada de entradas (sin extraer nada)."""
import re
import zipfile
import zlib

from . import sniff
from .content import DANGEROUS_EXT
from .limits import Limits
from .model import Level, Report

_READ_ERRORS = (
    zipfile.BadZipFile,
    OSError,
    EOFError,
    ValueError,
    zlib.error,
    OverflowError,
)
_DRIVE = re.compile(r"^[A-Za-z]:")
BUNDLE_EXT = (".app", ".pkg", ".mpkg", ".bundle", ".framework", ".plugin", ".workflow")


def suspicious_name(name):
    """Nombre de programa: extensión peligrosa o dentro de un paquete (.app, .pkg…)."""
    parts = [p for p in re.split(r"[/\\]", name) if p]
    if not parts:
        return False
    last = parts[-1]
    dot = last.rfind(".")
    if dot >= 0 and last[dot:].lower() in DANGEROUS_EXT:
        return True
    return any(p.lower().endswith(BUNDLE_EXT + (".command",)) for p in parts)


class TooLarge(Exception):
    """Una entrada real supera el límite por entrada o el presupuesto total."""


def open_zip(path, report, limits):
    try:
        return zipfile.ZipFile(path)
    except _READ_ERRORS:
        report.add(
            Level.RED,
            "ZIP_ILEGIBLE",
            "No se pudo leer el archivo como un zip. Puede estar dañado o "
            "incompleto (¿ha terminado la descarga?).",
        )
        return None


def _is_control(c):
    o = ord(c)
    return (
        o < 32
        or 0x7F <= o <= 0x9F
        or 0x202A <= o <= 0x202E
        or 0x2066 <= o <= 0x2069
        or o in (0x2028, 0x2029)
    )


def _dangerous_name(name):
    if name.startswith(("/", "\\")) or _DRIVE.match(name) or "\\" in name:
        return True
    if any(_is_control(c) for c in name):
        return True
    return ".." in name.split("/")


def _is_symlink(info):
    return (info.external_attr >> 16) & 0o170000 == 0o120000


def read_entry(zf, info, limits, budget):
    total = 0
    parts = []
    with zf.open(info) as fh:
        while True:
            block = fh.read(limits.chunk)
            if not block:
                break
            total += len(block)
            if total > limits.max_entry_bytes or len(block) > budget[0]:
                raise TooLarge(info.filename)
            budget[0] -= len(block)
            parts.append(block)
    return b"".join(parts)


def _check_prepended(zf, infos, path, report):
    offset = min((i.header_offset for i in infos), default=zf.start_dir)
    if offset <= 0:
        return
    try:
        if hasattr(path, "read"):
            path.seek(0)
            head = path.read(min(offset, 4096))
        else:
            with open(path, "rb") as fh:
                head = fh.read(min(offset, 4096))
    except OSError:
        head = b""
    kind = sniff.identify(head)
    if kind in sniff.EXECUTABLE_KINDS:
        report.add(
            Level.RED,
            "DATOS_PREVIOS_EJECUTABLES",
            f"Hay {offset} bytes de {sniff.KIND_DESCRIPTION[kind]} pegados antes del "
            "contenido del libro. Un libro normal no lleva eso.",
        )
    else:
        report.add(
            Level.YELLOW,
            "DATOS_PREVIOS",
            f"Hay {offset} bytes de datos extraños antes del contenido del libro.",
        )


def _check_mimetype(zf, infos, limits, report):
    ok = False
    entry = next((i for i in infos if i.filename == "mimetype"), None)
    # Una entrada cifrada no se lee (zipfile lanzaría RuntimeError): cuenta como no válida.
    # Que no sea la primera es sólo un detalle de empaquetado: no se avisa.
    if entry and entry.file_size <= 64 and not entry.flag_bits & 1:
        try:
            ok = read_entry(zf, entry, limits, [limits.chunk]) == b"application/epub+zip"
        except (TooLarge, NotImplementedError) + _READ_ERRORS:
            ok = False
    if not ok:
        report.add(
            Level.YELLOW,
            "MIMETYPE",
            "El archivo 'mimetype' falta o no dice 'application/epub+zip'.",
        )


def check_structure(zf, path, report, limits, *, epub=True):
    """`epub=False` para un ZIP corriente: no se exige el archivo 'mimetype'."""
    infos = zf.infolist()
    if len(infos) > limits.max_entries:
        report.add(Level.RED, "BOMBA_ZIP", f"El zip tiene {len(infos)} entradas, demasiadas.")
        return []
    if sum(i.file_size for i in infos) > limits.max_total_bytes:
        report.add(
            Level.RED, "BOMBA_ZIP", "El contenido descomprimido sería enorme (posible bomba zip)."
        )
        return []
    for i in infos:
        if (
            i.file_size >= limits.ratio_min_bytes
            and i.file_size / max(i.compress_size, 1) > limits.max_ratio
        ):
            report.add(
                Level.RED,
                "BOMBA_ZIP",
                "Una entrada se descomprime a un tamaño desproporcionado (posible bomba zip).",
                i.filename,
            )
            return []

    _check_prepended(zf, infos, path, report)
    if epub:
        _check_mimetype(zf, infos, limits, report)
    if len(zf.comment) > 1024:
        report.add(Level.YELLOW, "COMENTARIO_ZIP", "El zip lleva un comentario inusualmente largo.")

    readable = []
    seen = set()
    dup_reported = False
    for i in infos:
        if i.filename in seen and not dup_reported:
            report.add(
                Level.YELLOW,
                "NOMBRE_DUPLICADO",
                "Hay entradas con el mismo nombre; los lectores pueden elegir distinta.",
                i.filename,
            )
            dup_reported = True
        seen.add(i.filename)
        if _dangerous_name(i.filename):
            report.add(
                Level.RED,
                "RUTA_PELIGROSA",
                "Nombre de archivo peligroso (intenta salir de su carpeta).",
                i.filename,
            )
            continue
        if _is_symlink(i):
            report.add(
                Level.RED, "ENLACE_SIMBOLICO", "Contiene un enlace simbólico.", i.filename
            )
            continue
        if i.flag_bits & 1:
            # Cifrada no se puede leer, pero su nombre sí delata un programa.
            if suspicious_name(i.filename):
                report.add(
                    Level.RED,
                    "ARCHIVO_PELIGROSO",
                    f"Contiene un archivo peligroso: {i.filename}",
                    i.filename,
                )
            report.add(
                Level.YELLOW, "ZIP_CIFRADO", "Una entrada está cifrada; no se puede revisar.", i.filename
            )
            continue
        readable.append(i)
    return readable
