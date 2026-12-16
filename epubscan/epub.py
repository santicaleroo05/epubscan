"""Análisis de un EPUB completo: estructura, manifest, cifrado y contenido."""
import dataclasses
import io
import posixpath
import unicodedata
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile
import zlib

from . import zipcheck
from . import sniff
from .content import BENIGN_EXT, LEFTOVER_NAMES, scan_entry
from .limits import Limits
from .model import Finding, Level, Report
from .xmlsafe import UnsafeXML, parse_tree
from .zipcheck import TooLarge

CONTAINER = "META-INF/container.xml"
ENCRYPTION = "META-INF/encryption.xml"
OBFUSCATION_ALGOS = {
    "http://www.idpf.org/2008/embedding",
    "http://ns.adobe.com/pdf/enc#RC",
}
FONT_EXT = (".ttf", ".otf", ".woff", ".woff2")
MAX_LISTED = 10

_READ_ERRORS = (
    zipfile.BadZipFile,
    zlib.error,
    EOFError,
    OSError,
    ValueError,
    OverflowError,
    NotImplementedError,
)
_XML_ERRORS = (UnsafeXML, ET.ParseError)


def _norm(name):
    return unicodedata.normalize("NFC", name)


def _local(tag):
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _resolve(base_dir, href):
    """href de un manifest/URI -> nombre de entrada normalizado (o None si es externo)."""
    href = href.split("#", 1)[0]
    try:
        if not href or urllib.parse.urlparse(href).scheme:
            return None
    except ValueError:
        return None
    return _norm(posixpath.normpath(posixpath.join(base_dir, urllib.parse.unquote(href))))


def _listing(names):
    shown = ", ".join(names[:MAX_LISTED])
    if len(names) > MAX_LISTED:
        shown += f" y {len(names) - MAX_LISTED} más"
    return shown


def _damaged(report, what, path=None):
    report.add(
        Level.YELLOW,
        "ESTRUCTURA_DAÑADA",
        f"{what}; no se puede comprobar la estructura del libro.",
        path,
    )


def _opf_path(tree):
    for el in tree.iter():
        if _local(el.tag) == "rootfile":
            return el.get("full-path")
    return None


def _manifest_hrefs(tree, opf_dir):
    """-> {nombre normalizado: media-type declarado (o "")} de los items del manifest."""
    hrefs = {}
    for man in tree.iter():
        if _local(man.tag) != "manifest":
            continue
        for item in man:
            if _local(item.tag) == "item" and item.get("href"):
                resolved = _resolve(opf_dir, item.get("href"))
                if resolved:
                    hrefs.setdefault(resolved, item.get("media-type") or "")
    return hrefs


def _encrypted(tree):
    """-> lista de (algoritmo, nombre normalizado) de encryption.xml."""
    out = []
    for ed in tree.iter():
        if _local(ed.tag) != "EncryptedData":
            continue
        algo = uri = None
        for el in ed.iter():
            tag = _local(el.tag)
            if tag == "EncryptionMethod" and algo is None:
                algo = el.get("Algorithm")
            elif tag == "CipherReference" and uri is None:
                uri = el.get("URI")
        name = _resolve("", uri) if uri else None
        if name:
            out.append((algo or "", name))
    return out


def scan_epub(path: str, report: Report, limits: Limits) -> None:
    _scan_source(path, report, limits, 0, [limits.max_total_bytes])


def _scan_source(source, report, limits, depth, budget):
    """`source`: ruta o archivo en memoria; `budget` se comparte con los libros interiores."""
    zf = zipcheck.open_zip(source, report, limits)
    if zf is None:
        return
    with zf:
        _scan(zf, source, report, limits, depth, budget)


def _scan_nested(info, data, report, limits, budget, n_entries):
    """Analiza en memoria un .epub guardado dentro de otro libro (un solo nivel)."""
    entry = info.filename
    report.add(Level.YELLOW, "LIBRO_ANIDADO", f"Contiene otro libro dentro: {entry}", entry)
    sub = Report(report.file, report.kind, [])
    inner_limits = dataclasses.replace(
        limits,
        max_entries=max(limits.max_entries - n_entries, 0),
        max_total_bytes=max(budget[0], 0),
    )
    _scan_source(io.BytesIO(data), sub, inner_limits, 1, budget)
    for f in sub.findings:
        report.findings.append(
            Finding(f.level, f.code, "(libro interior) " + f.message,
                    f"{entry}!/{f.path or ''}")
        )


def _scan(zf, path, report, limits, depth=0, budget=None):
    infos = zipcheck.check_structure(zf, path, report, limits)
    if budget is None:
        budget = [limits.max_total_bytes]
    by_name = {}
    for i in infos:
        by_name.setdefault(_norm(i.filename), i)
    all_names = frozenset(by_name)

    cache = {}  # id(info) -> bytes | None (ilegible)

    def read(info):
        if id(info) in cache:
            return cache[id(info)]
        try:
            data = zipcheck.read_entry(zf, info, limits, budget)
        except TooLarge:
            raise
        except _READ_ERRORS:
            report.add(
                Level.RED,
                "ENTRADA_ILEGIBLE",
                f"No se ha podido leer {info.filename}; podría estar manipulado",
                info.filename,
            )
            data = None
        cache[id(info)] = data
        return data

    def tree_of(name):
        info = by_name.get(name)
        if info is None:
            return None, False
        data = read(info)
        if data is None:
            return None, True
        try:
            return parse_tree(data), True
        except _XML_ERRORS:
            return None, True

    try:
        # container.xml -> OPF
        opf_name = None
        opf_tree = None
        tree, _ = tree_of(CONTAINER)
        rel = _opf_path(tree) if tree is not None else None
        if rel:
            opf_name = _norm(rel)
            opf_tree, _ = tree_of(opf_name)
            if opf_tree is None:
                _damaged(report, "El paquete del libro (OPF) falta o no se puede leer", rel)
        else:
            _damaged(report, "Falta META-INF/container.xml o no indica dónde está el OPF", CONTAINER)

        # encryption.xml
        encrypted = set()
        obfuscated = set()
        if ENCRYPTION in by_name:
            etree, _ = tree_of(ENCRYPTION)
            if etree is None:
                _damaged(report, "META-INF/encryption.xml no se puede leer", ENCRYPTION)
            else:
                for algo, name in _encrypted(etree):
                    if algo in OBFUSCATION_ALGOS and name.lower().endswith(FONT_EXT):
                        obfuscated.add(name)
                    else:
                        encrypted.add(name)
        if encrypted:
            listed = sorted(n for n in (by_name[n].filename for n in encrypted if n in by_name))
            names = listed or sorted(encrypted)
            report.add(
                Level.YELLOW,
                "CONTENIDO_CIFRADO",
                f"Hay contenido cifrado (DRM), no se ha podido revisar: {_listing(names)}",
            )

        # manifest -> entradas no declaradas
        hrefs = {}
        if opf_tree is not None:
            hrefs = _manifest_hrefs(opf_tree, posixpath.dirname(opf_name))
            undeclared = []
            seen = set()
            for i in infos:
                n = _norm(i.filename)
                if (
                    i.filename.endswith("/")
                    or n.startswith("META-INF/")
                    or n == "mimetype"
                    or n == opf_name
                    or posixpath.basename(n) in LEFTOVER_NAMES
                    or posixpath.splitext(n)[1].lower() in BENIGN_EXT
                    or n in hrefs
                    or i.filename in seen
                ):
                    continue
                seen.add(i.filename)
                undeclared.append(i.filename)
            if undeclared:
                report.add(
                    Level.YELLOW,
                    "NO_DECLARADO",
                    "Hay archivos dentro del libro que su índice no declara: "
                    + _listing(undeclared),
                )

        # contenido de todas las entradas legibles
        for i in infos:
            if i.filename.endswith("/"):
                continue
            n = _norm(i.filename)
            data = read(i)
            if data is None:
                continue
            if n in encrypted:
                # Cifrado real no produce nada en rojo; contenido en claro disfrazado sí.
                probe = Report(report.file, report.kind, [])
                scan_entry(i.filename, data, probe, names=all_names, media_type=hrefs.get(n))
                for f in probe.findings:
                    if f.level == Level.RED:
                        report.add(f.level, f.code, f.message, f.path)
                continue
            if depth == 0 and n.lower().endswith(".epub") and sniff.identify(data[:4096], data[-512:] if len(data) >= 512 else b"") == "zip":
                _scan_nested(i, data, report, limits, budget, len(infos))
                continue
            scan_entry(i.filename, data, report, obfuscated=n in obfuscated, names=all_names,
                       media_type=hrefs.get(n))
    except TooLarge:
        report.add(
            Level.RED,
            "BOMBA_ZIP",
            "El contenido descomprimido es enorme (posible bomba zip); se deja de leer.",
        )
