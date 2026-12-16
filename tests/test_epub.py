import os
import tempfile
import unittest
import unicodedata
import zipfile
from unittest import mock

from epubscan import epub, zipcheck
from epubscan.limits import Limits
from epubscan.model import Level, Report
from tests.fabrica import make_epub, minimal_book

ENC_NS = "urn:oasis:names:tc:opendocument:xmlns:container"


def encryption(algo, uri):
    return (
        f'<?xml version="1.0"?><encryption xmlns="{ENC_NS}" '
        'xmlns:enc="http://www.w3.org/2001/04/xmlenc#">'
        f'<enc:EncryptedData><enc:EncryptionMethod Algorithm="{algo}"/>'
        f'<enc:CipherData><enc:CipherReference URI="{uri}"/></enc:CipherData>'
        '</enc:EncryptedData></encryption>'
    ).encode()


def scan(files, limits=None, **kw):
    with tempfile.TemporaryDirectory() as d:
        p = make_epub(os.path.join(d, "l.epub"), files, **kw)
        r = Report(p, "epub", [])
        epub.scan_epub(p, r, limits or Limits())
        return r


def codes(r):
    return {f.code for f in r.findings}


class TestScanEpub(unittest.TestCase):
    def test_minimal_green(self):
        r = scan(minimal_book())
        self.assertEqual(r.findings, [])
        self.assertEqual(r.verdict, Level.GREEN)

    def test_undeclared_entry(self):
        b = minimal_book()
        b["OEBPS/extra.dat"] = b"\x01\x02"
        r = scan(b)
        self.assertEqual(r.verdict, Level.YELLOW)
        f = [f for f in r.findings if f.code == "NO_DECLARADO"]
        self.assertEqual(len(f), 1)
        self.assertIn("OEBPS/extra.dat", f[0].message)

    def test_undeclared_capped_at_10(self):
        b = minimal_book()
        for i in range(15):
            b[f"OEBPS/x{i:02}.dat"] = b"\x01"
        f = [f for f in scan(b).findings if f.code == "NO_DECLARADO"]
        self.assertEqual(len(f), 1)
        self.assertIn("y 5 más", f[0].message)
        self.assertNotIn("x14", f[0].message)

    def test_undeclared_benign_type_not_reported(self):
        b = minimal_book()
        b["OEBPS/extra.png"] = b["OEBPS/portada.png"]
        b["OEBPS/Extra.PNG"] = b["OEBPS/portada.png"]
        self.assertNotIn("NO_DECLARADO", codes(scan(b)))

    def test_leftovers_not_undeclared(self):
        b = minimal_book()
        b["OEBPS/.DS_Store"] = b"\x00\x00\x00\x01Bud1"
        b["OEBPS/dir/"] = b""
        self.assertEqual(scan(b).findings, [])

    def test_missing_container(self):
        b = minimal_book()
        del b["META-INF/container.xml"]
        r = scan(b)
        self.assertIn("ESTRUCTURA_DAÑADA", codes(r))
        self.assertNotIn("NO_DECLARADO", codes(r))
        self.assertEqual(r.verdict, Level.YELLOW)

    def test_broken_container_and_missing_opf(self):
        b = minimal_book()
        b["META-INF/container.xml"] = b"<container"
        self.assertIn("ESTRUCTURA_DAÑADA", codes(scan(b)))
        b = minimal_book()
        del b["OEBPS/content.opf"]
        self.assertIn("ESTRUCTURA_DAÑADA", codes(scan(b)))

    def test_encrypted_font_obfuscation_green(self):
        b = minimal_book()
        b["OEBPS/f.otf"] = b"OTTO" + b"\x00" * 50
        b["META-INF/encryption.xml"] = encryption("http://www.idpf.org/2008/embedding", "OEBPS/f.otf")
        r = scan(b)
        self.assertEqual(r.findings, [])

    def test_encrypted_font_declared_green(self):
        b = minimal_book()
        b["OEBPS/content.opf"] = b["OEBPS/content.opf"].replace(
            b"</manifest>", b'<item id="f" href="f.otf" media-type="font/otf"/></manifest>')
        b["OEBPS/f.otf"] = b"\x12\x34" * 30
        b["META-INF/encryption.xml"] = encryption("http://ns.adobe.com/pdf/enc#RC", "OEBPS/f.otf")
        self.assertEqual(scan(b).verdict, Level.GREEN)

    def test_encrypted_listed_plaintext_malice_is_red(self):
        b = minimal_book()
        b["OEBPS/cap1.xhtml"] = b"<html><body><script>x</script></body></html>"
        b["META-INF/encryption.xml"] = encryption(
            "http://www.w3.org/2001/04/xmlenc#aes128-cbc", "OEBPS/cap1.xhtml")
        r = scan(b)
        self.assertIn("CONTENIDO_CIFRADO", codes(r))
        self.assertIn("JAVASCRIPT", codes(r))
        self.assertEqual(r.verdict, Level.RED)
        self.assertEqual(len([f for f in r.findings if f.code == "CONTENIDO_CIFRADO"]), 1)

    def test_real_ciphertext_only_yellow(self):
        b = minimal_book()
        b["OEBPS/cap1.xhtml"] = bytes((i * 37 + 11) % 256 for i in range(300))
        b["META-INF/encryption.xml"] = encryption(
            "http://www.w3.org/2001/04/xmlenc#aes128-cbc", "OEBPS/cap1.xhtml")
        r = scan(b)
        self.assertEqual(codes(r), {"CONTENIDO_CIFRADO"})
        self.assertEqual(r.verdict, Level.YELLOW)

    def test_crafted_hrefs_do_not_raise(self):
        b = minimal_book()
        b["OEBPS/content.opf"] = b["OEBPS/content.opf"].replace(
            b"</manifest>",
            b'<item id="a" href="//[x" media-type="text/css"/>'
            b'<item id="b" href="http://[::1" media-type="text/css"/></manifest>')
        b["META-INF/encryption.xml"] = encryption("http://x/alg", "//[")
        r = scan(b)
        self.assertIsNotNone(r.verdict)

    def test_unreadable_opf_continues(self):
        b = minimal_book()
        b["OEBPS/b.xhtml"] = b"<html><body><script>x</script></body></html>"
        real = zipcheck.read_entry

        def flaky(zf, info, limits, budget):
            if info.filename == "OEBPS/content.opf":
                raise zipfile.BadZipFile("bad crc")
            return real(zf, info, limits, budget)

        with mock.patch.object(epub.zipcheck, "read_entry", flaky):
            r = scan(b)
        self.assertIn("ENTRADA_ILEGIBLE", codes(r))
        self.assertIn("ESTRUCTURA_DAÑADA", codes(r))
        self.assertIn("JAVASCRIPT", codes(r))

    def test_obfuscation_on_non_font_is_encrypted(self):
        b = minimal_book()
        b["META-INF/encryption.xml"] = encryption(
            "http://www.idpf.org/2008/embedding", "OEBPS/cap1.xhtml")
        self.assertIn("CONTENIDO_CIFRADO", codes(scan(b)))

    def test_bad_encryption_xml(self):
        b = minimal_book()
        b["META-INF/encryption.xml"] = b"<encryption"
        self.assertIn("ESTRUCTURA_DAÑADA", codes(scan(b)))

    def test_script_in_undeclared_xhtml(self):
        b = minimal_book()
        b["OEBPS/oculto.xhtml"] = (
            b'<html xmlns="http://www.w3.org/1999/xhtml"><body><script>alert(1)</script></body></html>')
        r = scan(b)
        self.assertIn("JAVASCRIPT", codes(r))
        self.assertEqual(r.verdict, Level.RED)

    def test_href_url_encoded_and_fragment(self):
        b = minimal_book()
        b["OEBPS/Capítulo 2.xhtml"] = b["OEBPS/cap1.xhtml"]
        b["OEBPS/content.opf"] = b["OEBPS/content.opf"].replace(
            b"</manifest>",
            b'<item id="c2" href="Cap%C3%ADtulo%202.xhtml#a" media-type="application/xhtml+xml"/></manifest>')
        self.assertEqual(scan(b).findings, [])

    def test_nfd_names(self):
        b = minimal_book()
        name = unicodedata.normalize("NFD", "Capítulo.xhtml")
        b["OEBPS/" + name] = b["OEBPS/cap1.xhtml"]
        b["OEBPS/content.opf"] = b["OEBPS/content.opf"].replace(
            b"</manifest>",
            "<item id=\"c2\" href=\"Capítulo.xhtml\" media-type=\"application/xhtml+xml\"/></manifest>"
            .encode())
        self.assertEqual(scan(b).findings, [])

    def test_too_large_stops(self):
        r = scan(minimal_book(), Limits(max_total_bytes=100))
        self.assertIn("BOMBA_ZIP", codes(r))
        self.assertEqual(r.verdict, Level.RED)

    def test_corrupt_entry_is_unreadable_and_continues(self):
        b = minimal_book()
        b["OEBPS/b.xhtml"] = b"<html><body><script>x</script></body></html>"
        real = zipcheck.read_entry

        def flaky(zf, info, limits, budget):
            if info.filename == "OEBPS/estilo.css":
                raise zipfile.BadZipFile("bad crc")
            return real(zf, info, limits, budget)

        with mock.patch.object(epub.zipcheck, "read_entry", flaky):
            r = scan(b)
        self.assertIn("ENTRADA_ILEGIBLE", codes(r))
        self.assertIn("JAVASCRIPT", codes(r))

    def test_memory_error_propagates(self):
        def boom(*a, **k):
            raise MemoryError

        with mock.patch.object(epub, "scan_entry", boom):
            with self.assertRaises(MemoryError):
                scan(minimal_book())

    def test_not_a_zip(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.epub")
            with open(p, "wb") as fh:
                fh.write(b"nada")
            r = Report(p, "epub", [])
            epub.scan_epub(p, r, Limits())
            self.assertIn("ZIP_ILEGIBLE", codes(r))


class TestScriptNames(unittest.TestCase):
    def book(self, with_file):
        b = minimal_book()
        b["OEBPS/cap1.xhtml"] = b["OEBPS/cap1.xhtml"].replace(
            b"</head>", b'<script src="js/kobo.js"></script></head>')
        b["OEBPS/content.opf"] = b["OEBPS/content.opf"].replace(
            b"</manifest>", b'<item id="j" href="js/kobo.js" media-type="text/javascript"/></manifest>')
        if with_file:
            b["OEBPS/js/kobo.js"] = b"x()"
        return b

    def test_missing_src_yellow(self):
        r = scan(self.book(False))
        self.assertIn((Level.YELLOW, "SCRIPT_INERTE"), {(f.level, f.code) for f in r.findings})
        self.assertNotIn("JAVASCRIPT", codes(r))

    def test_present_src_red(self):
        r = scan(self.book(True))
        self.assertIn("JAVASCRIPT", codes(r))
        self.assertNotIn("SCRIPT_INERTE", codes(r))

    def test_nested_check_uses_remaining_limits(self):
        inner = inner_epub()
        b = minimal_book()
        b["OEBPS/otro.epub"] = inner
        r = scan(b, Limits(max_entries=len(b) + 1 + 2))
        self.assertIn("BOMBA_ZIP", codes(r))


def inner_epub(files=None, **kw):
    with tempfile.TemporaryDirectory() as d:
        p = make_epub(os.path.join(d, "i.epub"), files or minimal_book(), **kw)
        with open(p, "rb") as fh:
            return fh.read()


class TestNested(unittest.TestCase):
    NAME = "OEBPS/Misc/otro.epub"

    def outer(self, inner, limits=None):
        b = minimal_book()
        b[self.NAME] = inner
        return scan(b, limits)

    def test_clean_inner_is_yellow(self):
        r = self.outer(inner_epub())
        self.assertIn("LIBRO_ANIDADO", codes(r))
        self.assertNotIn("TIPO_DESCONOCIDO", codes(r))
        self.assertNotIn("ARCHIVO_PELIGROSO", codes(r))
        self.assertEqual(r.verdict, Level.YELLOW)
        f = [f for f in r.findings if f.code == "LIBRO_ANIDADO"][0]
        self.assertEqual(f.message, f"Contiene otro libro dentro: {self.NAME}")

    def test_inner_script_is_red_with_prefixed_path(self):
        b = minimal_book()
        b["OEBPS/cap1.xhtml"] = b["OEBPS/cap1.xhtml"].replace(b"<p>", b"<script>x()</script><p>")
        r = self.outer(inner_epub(b))
        self.assertEqual(r.verdict, Level.RED)
        f = [f for f in r.findings if f.code == "JAVASCRIPT"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].path, f"{self.NAME}!/OEBPS/cap1.xhtml")
        self.assertTrue(f[0].message.startswith("(libro interior) "))

    def test_three_levels_is_red(self):
        mid = minimal_book()
        mid["OEBPS/b.epub"] = inner_epub()
        r = self.outer(inner_epub(mid))
        self.assertEqual(r.verdict, Level.RED)
        f = [f for f in r.findings if f.code == "ARCHIVO_PELIGROSO"]
        self.assertEqual(f[0].path, f"{self.NAME}!/OEBPS/b.epub")

    def test_inner_counts_against_budget(self):
        b = minimal_book()
        b["OEBPS/grande.xhtml"] = b"<p>" + b"a" * 20000 + b"</p>"
        inner = inner_epub(b)
        outer_files = minimal_book()
        outer_files[self.NAME] = inner
        total = sum(len(v) for v in outer_files.values()) + 1000
        r = self.outer(inner, Limits(max_total_bytes=total))
        self.assertIn("BOMBA_ZIP", codes(r))
        self.assertEqual(r.verdict, Level.RED)

    def test_other_archive_still_red(self):
        b = minimal_book()
        b["OEBPS/x.zip"] = inner_epub()
        self.assertIn("ARCHIVO_PELIGROSO", codes(scan(b)))

    def test_epub_name_not_zip_is_not_nested(self):
        b = minimal_book()
        b["OEBPS/x.epub"] = b"no soy un zip"
        r = scan(b)
        self.assertNotIn("LIBRO_ANIDADO", codes(r))
        self.assertIn("TIPO_DESCONOCIDO", codes(r))


if __name__ == "__main__":
    unittest.main()


class FinalReviewEpubTests(unittest.TestCase):
    def book_with(self, name, data, media_type):
        b = minimal_book()
        b["OEBPS/" + name] = data
        b["OEBPS/content.opf"] = b["OEBPS/content.opf"].replace(
            b"</manifest>",
            f'<item id="c2" href="{name}" media-type="{media_type}"/></manifest>'.encode()
        ).replace(b"</spine>", b'<itemref idref="c2"/></spine>')
        return b

    def test_spine_txt_declared_xhtml_with_script(self):
        r = scan(self.book_with("cap2.txt", b"<html><body><script>x()</script></body></html>",
                                "application/xhtml+xml"))
        self.assertIn("JAVASCRIPT", codes(r))
        self.assertEqual(r.verdict, Level.RED)

    def test_media_type_alone_triggers_markup_scan(self):
        data = b"ID3\xff\xfe\x81<script>x()</script>"
        r = scan(self.book_with("cap2.mp3", data, "application/xhtml+xml"))
        self.assertIn("JAVASCRIPT", codes(r))
        r = scan(self.book_with("cap2.mp3", data, "audio/mpeg"))
        self.assertNotIn("JAVASCRIPT", codes(r))
