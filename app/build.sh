#!/usr/bin/env bash
# Compila el droplet "Analizador EPUB" en ~/Applications. Se puede repetir para actualizarlo.
#
# Variables opcionales:
#   PYTHON=/ruta/a/python3      Python 3.10 o superior a usar (si no, se busca uno).
#   INFORMES_DIR=/ruta          Carpeta de informes (por defecto ~/Library/Logs/Analizador EPUB).
set -euo pipefail

if [[ -z "${HOME:-}" || "$HOME" != /* ]]; then
    echo "HOME no está definido correctamente." >&2
    exit 1
fi

AQUI="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
RAIZ="$(cd -- "$AQUI/.." && pwd -P)"
APP="$HOME/Applications/Analizador EPUB.app"
INFORMES="${INFORMES_DIR:-$HOME/Library/Logs/Analizador EPUB}"

# --- Buscar un Python 3.10+ (nunca se instala nada) ---------------------------------
python_valido() {
    [[ -x "$1" ]] && "$1" -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null
}

PY=""
if [[ -n "${PYTHON:-}" ]]; then
    if python_valido "$PYTHON"; then
        PY="$PYTHON"
    else
        echo "PYTHON=$PYTHON no es un Python 3.10 o superior." >&2
        exit 1
    fi
else
    for candidato in \
        /Library/Frameworks/Python.framework/Versions/Current/bin/python3 \
        /opt/homebrew/bin/python3 \
        /usr/local/bin/python3 \
        /Library/Frameworks/Python.framework/Versions/3.*/bin/python3 \
        /opt/homebrew/bin/python3.1[0-9] \
        /usr/local/bin/python3.1[0-9] \
        /usr/bin/python3; do
        if python_valido "$candidato"; then
            PY="$candidato"
            break
        fi
    done
fi

if [[ -z "$PY" ]]; then
    echo "No se ha encontrado Python 3.10 o superior." >&2
    echo "Instálalo desde https://www.python.org/downloads/macos/ y vuelve a ejecutar este script." >&2
    exit 1
fi

mkdir -p "$HOME/Applications" "$INFORMES"

# Texto como literal de AppleScript: escapar \ y "
literal() {
    local t="${1//\\/\\\\}"
    printf '%s' "${t//\"/\\\"}"
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
FUENTE="$TMP/AnalizadorEPUB.applescript"
# Sustitución literal (sin sed) para no interpretar caracteres especiales de las rutas.
CONTENIDO="$(cat "$AQUI/AnalizadorEPUB.applescript")"
ESC_INF="$(literal "$INFORMES")"
ESC_PY="$(literal "$PY")"
# En bash >= 5.2, "&" en el reemplazo significaría "el texto encontrado": desactivarlo.
shopt -u patsub_replacement 2>/dev/null || true
CONTENIDO="${CONTENIDO//__INFORMES__/$ESC_INF}"
CONTENIDO="${CONTENIDO//__PYTHON__/$ESC_PY}"
printf '%s\n' "$CONTENIDO" > "$FUENTE"

rm -rf "$APP"
osacompile -o "$APP" "$FUENTE"

MOTOR="$APP/Contents/Resources/motor"
mkdir -p "$MOTOR/epubscan"
cp "$RAIZ/analizar.py" "$MOTOR/"
cp "$RAIZ"/epubscan/*.py "$MOTOR/epubscan/"

# El motor se añade después de que osacompile firme la app: volver a firmar (ad hoc).
codesign --force --deep -s - "$APP"

echo "App creada: $APP"
echo "Python:     $PY"
echo "Informes:   $INFORMES"
