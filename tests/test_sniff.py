import os
import tempfile
import unittest

from epubscan import sniff
from epubscan.sniff import identify


class IdentifyTests(unittest.TestCase):
    def check(self, expected, head, tail=b""):
        self.assertEqual(identify(head, tail), expected, head[:16])

    def test_macho(self):
        for m in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
                  b"\xfe\xed\xfa\xce"):
            self.check("macho", m + b"\x00" * 12)

    def test_fat_macho_vs_java(self):
        self.check("macho", b"\xca\xfe\xba\xbe" + (2).to_bytes(4, "big") + b"\0" * 8)
        self.check("macho", b"\xca\xfe\xba\xbe" + (20).to_bytes(4, "big"))
        self.check("java_class", b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\0" * 8)
        self.check("java_class", b"\xca\xfe\xba\xbe" + (45).to_bytes(4, "big"))
        self.check("macho", b"\xca\xfe\xba\xbe" + (30).to_bytes(4, "big"))

    def test_fat64_and_swapped_fat(self):
        for m in (b"\xca\xfe\xba\xbf", b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca"):
            self.check("macho", m + b"\x00" * 12)

    def test_executables(self):
        self.check("elf", b"\x7fELF\x02\x01")
        self.check("pe", b"MZ\x90\x00")
        self.check("script", b"#!/bin/sh\necho hola\n")
        self.check("xar", b"xar!\x00\x1c")
        self.check("ole", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 8)

    def test_dmg(self):
        trailer = b"koly" + b"\x00" * 508
        self.check("dmg", b"\x00" * 100, b"\x01" * 100 + trailer)
        self.check("dmg", b"\x89PNG\r\n\x1a\n", trailer)
        self.check("dmg", b"PK\x03\x04", b"\x01" * 10 + trailer)
        self.check("dmg", b"hola\n", trailer)
        self.check("unknown", b"\x00\xff" * 50, b"koly" + b"\x01" * 600)
        self.check("unknown", b"\x00\xff" * 50, b"koly" + b"\x01" * 100)

    def test_text_with_koly_is_not_dmg(self):
        self.check("text", b"hola mundo\n", b"hola koly mundo\n")
        self.check("text", b"hola\n", b"x" * 100 + b"koly" + b"y" * 300)

    def test_zip(self):
        self.check("zip", b"PK\x03\x04rest")
        self.check("zip", b"PK\x05\x06" + b"\0" * 18)

    def test_documents_and_images(self):
        self.check("pdf", b"%PDF-1.7")
        self.check("mobi", b"\x00" * 60 + b"BOOKMOBI" + b"\x00" * 8)
        self.check("png", b"\x89PNG\r\n\x1a\n\x00")
        self.check("jpeg", b"\xff\xd8\xff\xe0")
        self.check("gif", b"GIF87a\x01")
        self.check("gif", b"GIF89a\x01")
        self.check("webp", b"RIFF\x10\x00\x00\x00WEBPVP8 ")
        self.check("unknown", b"RIFF\x10\x00\x00\x00WAVEfmt ")
        self.check("bmp", b"BM\x36\x00\x00\x00")

    def test_fonts(self):
        self.check("ttf", b"\x00\x01\x00\x00\x00\x0f")
        self.check("ttf", b"true\x00\x0f")
        self.check("otf", b"OTTO\x00\x0f")
        self.check("woff", b"wOFF\x00\x01")
        self.check("woff2", b"wOF2\x00\x01")

    def test_xml_html_text(self):
        self.check("xml", b"<?xml version='1.0'?><a/>")
        self.check("xml", b"\xef\xbb\xbf  \n<?xml version='1.0'?>")
        self.check("html", b"<!DOCTYPE html><html>")
        self.check("html", b"<!doctype HTML>")
        self.check("html", b"\n <HTML lang='es'>")
        self.check("text", b"Hola mundo\nsegunda linea\n")
        self.check("text", "Canción ñandú\n".encode("utf-8"))

    def test_text_truncated_utf8_char(self):
        data = ("a" * 10 + "ñ").encode("utf-8")[:-1]
        self.check("text", data)

    def test_empty_unknown(self):
        self.check("empty", b"")
        self.check("unknown", b"\x00\x01\x02\x03\x04\x05")
        self.check("unknown", b"\xff\xfe\xfd\xfc")

    def test_script_beats_text(self):
        self.check("script", b"#!python\nprint(1)")

    def test_tables(self):
        self.assertEqual(
            sniff.EXECUTABLE_KINDS,
            frozenset({"macho", "elf", "pe", "script", "xar", "dmg", "ole", "java_class"}))
        self.assertEqual(sniff.KIND_DESCRIPTION["macho"], "un programa de Mac")
        self.assertEqual(sniff.KIND_DESCRIPTION["xar"], "un instalador de Mac (.pkg)")
        self.assertEqual(sniff.KIND_DESCRIPTION["dmg"], "una imagen de disco (.dmg)")
        self.assertEqual(sniff.KIND_DESCRIPTION["pe"], "un programa de Windows (.exe)")
        for k in sniff.EXECUTABLE_KINDS:
            self.assertIn(k, sniff.KIND_DESCRIPTION)


class SniffFileTests(unittest.TestCase):
    def _kind(self, data):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "f")
            with open(p, "wb") as f:
                f.write(data)
            return sniff.sniff_file(p)

    def test_zip_file(self):
        self.assertEqual(self._kind(b"PK\x03\x04" + b"\0" * 10000), "zip")

    def test_dmg_trailer_in_large_file(self):
        self.assertEqual(self._kind(b"\x00\x01" * 20000 + b"koly" + b"\0" * 508), "dmg")

    def test_empty_file(self):
        self.assertEqual(self._kind(b""), "empty")


if __name__ == "__main__":
    unittest.main()
