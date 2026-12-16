"""Línea de órdenes: analizar [--json] [--informe RUTA] [--droplet] rutas…"""
import argparse
import os
import sys

from . import outer
from .model import Level
from .report import clean, detail_text, file_line, summary_text, to_json

SIN_ARCHIVOS = "No se ha recibido ningún archivo."
FALLO = "🔴 No se ha podido completar el análisis. Por seguridad, no abras estos archivos."
USO = "uso: analizar [-h] [--json] [--informe RUTA] [--droplet] [RUTA ...]"


class _ArgError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise _ArgError(message)


def _parser():
    p = _Parser(
        prog="analizar",
        usage=USO,
        add_help=False,
        allow_abbrev=False,
        description="Analiza archivos EPUB descargados y avisa si parecen peligrosos.",
    )
    p.add_argument("-h", "--help", action="store_true", help="Muestra esta ayuda")
    p.add_argument("paths", nargs="*", metavar="RUTA", help="archivos o carpetas a analizar")
    p.add_argument("--json", action="store_true", help="imprime el resultado en JSON")
    p.add_argument("--informe", metavar="RUTA", help="guarda el informe detallado en este archivo")
    p.add_argument("--droplet", action="store_true",
                   help="modo del icono del Dock: imprime un resumen y devuelve siempre 0")
    p._optionals.title = "opciones"
    p._positionals.title = "argumentos"
    return p


def _try_write(text, dest):
    try:
        parent = os.path.dirname(dest)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(dest, "w", encoding="utf-8", errors="replace") as fh:
            fh.write(text)
        return True
    except (OSError, ValueError):
        return False


def _write_report(text, dest):
    """Devuelve la nota a mostrar (o None si se guardó donde se pidió)."""
    if _try_write(text, dest):
        return None
    fallback = os.path.expanduser("~/Library/Caches/AnalizadorEPUB/informe.txt")
    if _try_write(text, fallback):
        return f"Informe guardado en: {fallback}"
    return "No se pudo guardar el informe."


def _empty_folders(paths):
    """Carpetas sin libros (las ilegibles se avisan aparte)."""
    out = []
    for p in paths:
        if os.path.isdir(p):
            errors = []
            if not outer.collect([p], errors) and not errors:
                out.append(p)
    return out


def _run(argv):
    parser = _parser()
    try:
        args = parser.parse_args(argv)
    except _ArgError as e:
        if "--droplet" in argv:
            print(FALLO)
            return 0
        print(USO, file=sys.stderr)
        print(f"analizar: error: {clean(e)}", file=sys.stderr)
        return 2
    if args.help:
        parser.print_help()
        return 0
    if not args.paths:
        if args.droplet:
            print(SIN_ARCHIVOS)
            return 0
        parser.print_usage(sys.stderr)
        return 2

    empty = _empty_folders(args.paths)
    unreadable = []
    reports = [outer.scan_path(p) for p in outer.collect(args.paths, unreadable)]
    unreadable = list(dict.fromkeys(unreadable))
    if args.droplet and len(empty) > 1:
        notes = [f"No se encontraron libros EPUB en {len(empty)} carpetas."]
    else:
        notes = [f"No se encontraron libros EPUB en: {clean(p)}" for p in empty]
    if args.droplet and len(unreadable) > 1:
        notes.append(f"No se han podido leer {len(unreadable)} carpetas.")
    else:
        notes += [f"No se ha podido leer la carpeta: {clean(p)}" for p in unreadable]

    if args.informe:
        note = _write_report(detail_text(reports), args.informe)
        if note:
            notes.append(note)

    if args.droplet:
        text = summary_text(reports)
        print("\n".join([text] + notes))
        return 0

    if args.json:
        print(to_json(reports))
        for n in notes:
            print(n, file=sys.stderr)
    else:
        for r in reports:
            print(file_line(r, r.file))
        for n in notes:
            print(n)
        counts = {lv: sum(1 for r in reports if r.verdict == lv) for lv in Level}
        print(f"🟢 {counts[Level.GREEN]}  🟡 {counts[Level.YELLOW]}  🔴 {counts[Level.RED]}")
    if counts_has(reports, Level.RED):
        return 2
    if counts_has(reports, Level.YELLOW):
        return 1
    return 0


def counts_has(reports, level):
    return any(r.verdict == level for r in reports)


def main(argv: list[str]) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    try:
        return _run(argv)
    except KeyboardInterrupt:
        return 130
    except Exception:
        if "--droplet" in argv:
            print(FALLO)
            return 0
        print(FALLO, file=sys.stderr)
        return 2
