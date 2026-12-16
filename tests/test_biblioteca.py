import os
import sys
import time
import unittest
from pathlib import Path

from epubscan.model import Level
from epubscan.outer import collect, scan_path

# Prueba opcional con una biblioteca real: sólo se ejecuta si se indica la carpeta con
# EPUBSCAN_BIBLIOTECA=/ruta/a/mis/libros (los libros sólo se leen, nunca se modifican).
_RUTA = os.environ.get("EPUBSCAN_BIBLIOTECA", "")
BIBLIOTECA = Path(_RUTA).expanduser() if _RUTA else None
REPO = Path(__file__).resolve().parents[1]


def _libros():
    if BIBLIOTECA is None or not BIBLIOTECA.is_dir():
        return []
    carpetas = [str(p) for p in sorted(BIBLIOTECA.iterdir())
                if p.is_dir() and p.resolve() != REPO]
    sueltos = [str(p) for p in sorted(BIBLIOTECA.iterdir()) if p.is_file()]
    return collect(sueltos + carpetas)


class BibliotecaReal(unittest.TestCase):
    def test_biblioteca(self):
        libros = [p for p in _libros() if p.lower().endswith(".epub")]
        if not libros:
            self.skipTest("define EPUBSCAN_BIBLIOTECA para probar con una biblioteca real")
        print(f"\n[biblioteca] {len(libros)} libros encontrados", file=sys.stderr)
        rojos, lentos = [], []
        for ruta in libros:
            t0 = time.monotonic()
            informe = scan_path(ruta)
            dt = time.monotonic() - t0
            nombre = Path(ruta).name
            if dt >= 10:
                lentos.append((nombre, round(dt, 1)))
            if informe.verdict == Level.RED:
                rojos.append(nombre)
            for f in informe.findings:
                if f.level == Level.YELLOW or f.level == Level.RED:
                    print(f"[biblioteca] {f.level.emoji} {nombre}: {f.code}: {f.message}",
                          file=sys.stderr)
        self.assertEqual(rojos, [])
        self.assertEqual(lentos, [])


if __name__ == "__main__":
    unittest.main()
