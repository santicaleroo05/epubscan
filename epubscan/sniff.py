"""Identificación de tipo de archivo por contenido (nunca por extensión)."""

EXECUTABLE_KINDS = frozenset(
    {"macho", "elf", "pe", "script", "xar", "dmg", "ole", "java_class"}
)

KIND_DESCRIPTION = {
    "zip": "un archivo comprimido (zip)",
    "macho": "un programa de Mac",
    "elf": "un programa de Linux",
    "pe": "un programa de Windows (.exe)",
    "script": "un script (programa en texto)",
    "xar": "un instalador de Mac (.pkg)",
    "dmg": "una imagen de disco (.dmg)",
    "ole": "un documento antiguo de Office (puede llevar macros)",
    "java_class": "un programa de Java",
    "pdf": "un documento PDF",
    "mobi": "un libro Mobi/Kindle",
    "png": "una imagen PNG",
    "jpeg": "una imagen JPEG",
    "gif": "una imagen GIF",
    "webp": "una imagen WebP",
    "bmp": "una imagen BMP",
    "ttf": "una fuente TrueType",
    "otf": "una fuente OpenType",
    "woff": "una fuente web (WOFF)",
    "woff2": "una fuente web (WOFF2)",
    "xml": "un documento XML",
    "html": "una página web (HTML)",
    "text": "un archivo de texto",
    "empty": "un archivo vacío",
    "unknown": "un archivo de tipo desconocido",
}

_MACHO_MAGICS = (
    b"\xca\xfe\xba\xbf",
    b"\xbe\xba\xfe\xca",
    b"\xbf\xba\xfe\xca",
    b"\xcf\xfa\xed\xfe",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xfe\xed\xfa\xce",
)
_BOM = b"\xef\xbb\xbf"


def _is_text(head: bytes) -> bool:
    import codecs

    if b"\x00" in head:
        return False
    try:
        codecs.getincrementaldecoder("utf-8")().decode(head, final=False)
    except UnicodeDecodeError:
        return False
    for ch in head.decode("utf-8", errors="ignore"):
        if ord(ch) < 32 and ch not in "\t\n\r\f":
            return False
        if ch == "\x7f":
            return False
    return True


def identify(head: bytes, tail: bytes = b"") -> str:
    if not head:
        return "empty"
    # El dmg se reconoce por su bloque final de 512 B ("koly" al inicio); la
    # cabecera puede ser cualquier cosa, así que va antes que los tipos benignos.
    if len(tail) >= 512 and tail[-512:-508] == b"koly":
        return "dmg"
    # Ejecutables y contenedores con firma fija, antes que texto.
    if head.startswith(b"\xca\xfe\xba\xbe"):
        if len(head) >= 8:
            value = int.from_bytes(head[4:8], "big")
            if value >= 45:
                return "java_class"
        return "macho"
    if head.startswith(_MACHO_MAGICS):
        return "macho"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"MZ"):
        return "pe"
    if head.startswith(b"#!"):
        return "script"
    if head.startswith(b"xar!"):
        return "xar"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if head.startswith(b"%PDF"):
        return "pdf"
    if head[60:68] == b"BOOKMOBI":
        return "mobi"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if head.startswith(b"RIFF") and head[8:12] == b"WEBP":
        return "webp"
    if head.startswith(b"BM"):
        return "bmp"
    if head.startswith((b"\x00\x01\x00\x00", b"true")):
        return "ttf"
    if head.startswith(b"OTTO"):
        return "otf"
    if head.startswith(b"wOFF"):
        return "woff"
    if head.startswith(b"wOF2"):
        return "woff2"
    stripped = head[3:] if head.startswith(_BOM) else head
    stripped = stripped.lstrip(b" \t\r\n\f")
    if stripped.startswith(b"<?xml"):
        return "xml"
    low = stripped[:15].lower()
    if low.startswith(b"<!doctype html") or low.startswith(b"<html"):
        return "html"
    if _is_text(head):
        return "text"
    return "unknown"


def sniff_file(path: str) -> str:
    with open(path, "rb") as f:
        head = f.read(4096)
        tail = b""
        if len(head) == 4096:
            size = f.seek(0, 2)
            f.seek(max(size - 512, 0))
            tail = f.read(512)
        else:
            tail = head[-512:]
    return identify(head, tail)
