"""Fábrica de EPUB de prueba (sólo para tests)."""
import io
import struct
import zipfile
import zlib


def _png_1x1() -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        body = tag + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\xff\xff\xff")
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def minimal_book() -> dict:
    container = (
        '<?xml version="1.0"?>\n'
        '<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">'
        '<rootfiles><rootfile full-path="OEBPS/content.opf" '
        'media-type="application/oebps-package+xml"/></rootfiles></container>'
    )
    opf = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<package xmlns="http://www.idpf.org/2007/opf" version="2.0" unique-identifier="id">'
        '<metadata xmlns:dc="http://purl.org/dc/elements/1.1/">'
        '<dc:title>Libro</dc:title><dc:language>es</dc:language>'
        '<dc:identifier id="id">urn:uuid:1</dc:identifier></metadata>'
        '<manifest>'
        '<item id="cap1" href="cap1.xhtml" media-type="application/xhtml+xml"/>'
        '<item id="css" href="estilo.css" media-type="text/css"/>'
        '<item id="portada" href="portada.png" media-type="image/png"/>'
        '</manifest>'
        '<spine><itemref idref="cap1"/></spine></package>'
    )
    cap1 = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.1//EN" '
        '"http://www.w3.org/TR/xhtml11/DTD/xhtml11.dtd">\n'
        '<html xmlns="http://www.w3.org/1999/xhtml"><head><title>Cap&nbsp;1</title>'
        '<link rel="stylesheet" type="text/css" href="estilo.css"/></head>'
        '<body><p>Hola&nbsp;mundo</p></body></html>'
    )
    return {
        "META-INF/container.xml": container.encode(),
        "OEBPS/content.opf": opf.encode(),
        "OEBPS/cap1.xhtml": cap1.encode(),
        "OEBPS/estilo.css": b"p { margin: 0; }\n",
        "OEBPS/portada.png": _png_1x1(),
    }


def make_epub(dest, files, *, mimetype=b"application/epub+zip", prepend=b"", raw_infos=()):
    """Escribe un EPUB en `dest` y devuelve `dest`.

    `raw_infos`: lista de (ZipInfo, bytes) que se añaden tal cual; se conservan
    flag_bits y, si son distintos de 0, file_size/compress_size declarados.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        if mimetype is not None:
            zf.writestr(zipfile.ZipInfo("mimetype"), mimetype, zipfile.ZIP_STORED)
        for name, data in files.items():
            zf.writestr(name, data)
        for info, data in raw_infos:
            flags, fsize, csize = info.flag_bits, info.file_size, info.compress_size
            zf.writestr(info, data)
            info.flag_bits = flags
            if fsize:
                info.file_size = fsize
            if csize:
                info.compress_size = csize
    with open(dest, "wb") as fh:
        fh.write(prepend + buf.getvalue())
    return dest
