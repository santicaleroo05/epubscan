"""Textos e informes: resumen, detalle y JSON."""
import json
import os
import re

from .model import Level, Report

NOTA_FINAL = (
    "Este análisis busca programas, código y trucos escondidos. No puede detectar "
    "fallos de seguridad todavía desconocidos en imágenes o fuentes: mantén macOS actualizado."
)


_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")


def clean(text) -> str:
    """Sustituye por '?' controles, saltos de línea y marcas bidi de texto no fiable."""
    return _CONTROL.sub("?", str(text))


def most_severe(report: Report):
    """Finding más grave (el primero si hay empate), o None."""
    best = None
    for f in report.findings:
        if best is None or f.level > best.level:
            best = f
    return best


def file_line(report: Report, name: str) -> str:
    line = f"{report.verdict.emoji} {clean(name)} — {report.verdict.label}"
    if report.verdict != Level.GREEN:
        top = most_severe(report)
        if top is not None:
            line += f": {clean(top.message)}"
    return line


def summary_text(reports: list[Report], max_lines: int = 15) -> str:
    lines = [f"{len(reports)} archivo(s) analizado(s)"]
    ordered = sorted(reports, key=lambda r: -int(r.verdict))  # estable
    for r in ordered[:max_lines]:
        line = file_line(r, os.path.basename(r.file.rstrip("/")) or r.file)
        extra = len(r.findings) - 1
        if r.verdict != Level.GREEN and extra > 0:
            line += f" (+{extra} más)"
        lines.append(line)
    rest = len(ordered) - max_lines
    if rest > 0:
        lines.append(f"… y {rest} más (ver informe)")
    return "\n".join(lines)


def detail_text(reports: list[Report]) -> str:
    out = []
    for r in reports:
        out.append(clean(r.file))
        out.append(f"  {r.verdict.emoji} {r.verdict.label}")
        if r.origin:
            out.append("  Descargado de: " + ", ".join(clean(o) for o in r.origin))
        if r.verdict == Level.GREEN:
            out.append("  Sin señales de peligro")
        for f in r.findings:
            line = f"  {f.level.emoji} [{clean(f.code)}] {clean(f.message)}"
            if f.path:
                line += f" ({clean(f.path)})"
            out.append(line)
        out.append("")
    out.append(NOTA_FINAL)
    return "\n".join(out) + "\n"


def to_json(reports: list[Report]) -> str:
    data = [
        {
            "file": r.file,
            "kind": r.kind,
            "verdict": r.verdict.label,
            "level": int(r.verdict),
            "origin": r.origin,
            "findings": [
                {"level": int(f.level), "code": f.code, "message": f.message, "path": f.path}
                for f in r.findings
            ],
        }
        for r in reports
    ]
    return json.dumps(data, ensure_ascii=False, indent=2)
