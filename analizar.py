"""Punto de entrada: python3 -I analizar.py [--droplet] [--json] [--informe RUTA] rutas…"""
import os
import sys

if sys.version_info < (3, 10):
    print("Este programa necesita Python 3.10 o más reciente.", file=sys.stderr)
    sys.exit(2)

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from epubscan import cli  # noqa: E402

if __name__ == "__main__":
    sys.exit(cli.main(sys.argv[1:]))
