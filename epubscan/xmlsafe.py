"""Análisis seguro de XML: detecta entidades y DTD peligrosas sin resolver nada."""
import pyexpat
import xml.etree.ElementTree as ET

from .model import Finding, Level

STANDARD_PUBLIC_IDS = frozenset({
    "-//W3C//DTD XHTML 1.1//EN",
    "-//W3C//DTD XHTML 1.0 Strict//EN",
    "-//W3C//DTD XHTML 1.0 Transitional//EN",
    "-//W3C//DTD XHTML Basic 1.1//EN",
    "-//NISO//DTD ncx 2005-1//EN",
    "-//NISO//DTD dtbook 2005-3//EN",
    "-//W3C//DTD SVG 1.1//EN",
    "+//ISBN 0-9673008-1-9//DTD OEB 1.0.1 Package//EN",
    "-//OASIS//DTD DocBook XML V4.5//EN",
})
_SYSTEM_PREFIXES = ("http://www.w3.org/", "http://www.daisy.org/", "http://openebook.org/")

_MESSAGES = {
    "XML_ENTIDAD": "Contiene declaraciones de entidades XML, una técnica usada para ataques",
    "XML_SUBCONJUNTO": "Contiene un subconjunto DTD interno, que no es normal en un libro",
    "XML_DTD_EXTERNA": "Referencia una definición de documento (DTD) externa no estándar",
}


class UnsafeXML(Exception):
    pass


class _Stop(Exception):
    pass


def _strip(data: bytes) -> bytes:
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    return data.lstrip(b" \t\r\n")


def scan_xml(data: bytes, path: str) -> list:
    """Devuelve hallazgos de seguridad del XML. No lanza, salvo MemoryError/RecursionError."""
    found = {}

    def add(code):
        if code not in found:
            found[code] = Finding(Level.RED, code, _MESSAGES[code], path)

    def start_doctype(name, sysid, pubid, has_internal):
        if has_internal:
            add("XML_SUBCONJUNTO")
        if pubid is not None and pubid not in STANDARD_PUBLIC_IDS:
            add("XML_DTD_EXTERNA")
        elif sysid is not None and not sysid.startswith(_SYSTEM_PREFIXES):
            add("XML_DTD_EXTERNA")

    def entity_decl(*args):
        add("XML_ENTIDAD")
        raise _Stop

    try:
        parser = pyexpat.ParserCreate()
        parser.SetParamEntityParsing(pyexpat.XML_PARAM_ENTITY_PARSING_NEVER)
        parser.StartDoctypeDeclHandler = start_doctype
        parser.EntityDeclHandler = entity_decl
        parser.ExternalEntityRefHandler = lambda *a: 0
        parser.Parse(_strip(data), True)
    except _Stop:
        pass
    except (MemoryError, RecursionError):
        raise
    except Exception:
        pass
    return list(found.values())


def parse_tree(data: bytes) -> ET.Element:
    if any(f.level == Level.RED for f in scan_xml(data, "")):
        raise UnsafeXML("XML con entidades o DTD peligrosas")
    return ET.fromstring(data)
