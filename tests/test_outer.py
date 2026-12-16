import io
import os
import tempfile
import time
import unittest
import zipfile
from unittest import mock

from epubscan import outer
from epubscan.limits import Limits
from epubscan.model import Level
from tests import fabrica

MACHO = b"\xcf\xfa\xed\xfe" + b"\x00" * 100


def codes(report):
    return {f.code for f in report.findings}


class Base(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.d = self._td.name

    def write(self, name, data=b""):
        p = os.path.join(self.d, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def zip_with(self, name, entries):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for n, data in entries.items():
                z.writestr(n, data)
        return self.write(name, buf.getvalue())


class TestScanPath(Base):
    def test_trailing_space_dot_dodge(self):
        for name in ("libro.command ", "libro.command.", "libro.app .", "libro.command\u00a0"):
            r = outer.scan_path(self.write(name, b"#!/bin/sh\necho"))
            self.assertEqual(r.verdict, Level.RED, name)
        self.assertEqual(
            outer.scan_path(self.write("x.epub.zip.", b"x")).verdict, Level.RED)
        self.assertEqual(
            outer.scan_path(self.write("x.crdownload ", b"x")).kind, "descarga")

    def test_trailing_space_epub_still_scanned(self):
        p = self.zip_with("libro.epub ", dict(fabrica.minimal_book()))
        r = outer.scan_path(p)
        self.assertEqual(r.kind, "epub")
        self.assertEqual(outer.collect([self.d]), [p])

    def test_executable_bit_text_is_red(self):
        p = self.write("libro", b"echo hola\nrm -rf x\n")
        os.chmod(p, 0o755)
        r = outer.scan_path(p)
        self.assertEqual(r.verdict, Level.RED)
        self.assertIn("NO_ES_UN_LIBRO", codes(r))
        self.assertIn("ejecutable", r.findings[0].message)

    def test_executable_bit_on_epub_unchanged(self):
        p = self.zip_with("a.epub", dict(fabrica.minimal_book()))
        before = outer.scan_path(p).verdict
        os.chmod(p, 0o755)
        r = outer.scan_path(p)
        self.assertEqual(r.verdict, before)
        self.assertNotIn("NO_ES_UN_LIBRO", codes(r))

    def test_bundle_dir(self):
        app = os.path.join(self.d, "X.app", "Contents")
        os.makedirs(app)
        open(os.path.join(app, "Info.plist"), "w").close()
        r = outer.scan_path(os.path.join(self.d, "X.app"))
        self.assertEqual(r.kind, "app")
        self.assertIn("APLICACION", codes(r))
        self.assertEqual(r.verdict, Level.RED)

    def test_plain_dir(self):
        p = os.path.join(self.d, "X.epub")
        os.mkdir(p)
        r = outer.scan_path(p)
        self.assertEqual(r.kind, "carpeta")
        self.assertEqual(r.verdict, Level.YELLOW)

    def test_double_extension(self):
        r = outer.scan_path(self.write("libro.epub.app", b"x"))
        self.assertIn("DOBLE_EXTENSION", codes(r))
        self.assertIn(".app", r.findings[0].message)

    def test_download_before_double(self):
        r = outer.scan_path(self.write("libro.epub.crdownload", b"x"))
        self.assertEqual(codes(r), {"DESCARGA_INCOMPLETA"})
        self.assertEqual(r.kind, "descarga")

    def test_macho_as_epub(self):
        r = outer.scan_path(self.write("libro.epub", MACHO))
        self.assertIn("NO_ES_UN_LIBRO", codes(r))
        self.assertIn("programa de Mac", r.findings[0].message)

    def test_xar_as_epub(self):
        r = outer.scan_path(self.write("libro.epub", b"xar!" + b"\0" * 50))
        self.assertEqual(r.verdict, Level.RED)
        self.assertIn(".pkg", r.findings[0].message)

    def test_truncated_epub(self):
        p = self.write("libro.epub", b"PK\x03\x04" + b"\x00" * 30)
        r = outer.scan_path(p)
        self.assertEqual(r.verdict, Level.RED)
        self.assertTrue(any("¿Ha terminado la descarga?" in f.message for f in r.findings))

    def test_zip_with_command(self):
        r = outer.scan_path(self.zip_with("regalo.zip", {"instalar.command": b"echo"}))
        self.assertIn("ZIP_CON_PROGRAMA", codes(r))
        self.assertEqual(r.kind, "zip")

    def test_zip_with_bundle_inside(self):
        r = outer.scan_path(self.zip_with("a.zip", {"Libro.app/Contents/MacOS/x": b"hola"}))
        self.assertIn("ZIP_CON_PROGRAMA", codes(r))

    def test_zip_with_hidden_macho(self):
        r = outer.scan_path(self.zip_with("a.zip", {"leeme.txt": MACHO}))
        self.assertIn("ZIP_CON_PROGRAMA", codes(r))

    def test_plain_zip(self):
        r = outer.scan_path(self.zip_with("a.zip", {"leeme.txt": b"hola"}))
        self.assertIn("NO_ES_EPUB", codes(r))
        self.assertNotIn("ZIP_CON_PROGRAMA", codes(r))
        self.assertIn("Es un ZIP, no un libro", [f.message for f in r.findings])

    def test_epub_renamed_zip(self):
        p = self.write("libro.zip")
        fabrica.make_epub(p, fabrica.minimal_book())
        r = outer.scan_path(p)
        self.assertEqual(r.kind, "epub")
        self.assertNotIn("NO_ES_EPUB", codes(r))

    def test_pdf(self):
        r = outer.scan_path(self.write("libro.pdf", b"%PDF-1.4 hola"))
        self.assertEqual(r.verdict, Level.YELLOW)
        self.assertEqual(r.kind, "pdf")

    def test_empty(self):
        r = outer.scan_path(self.write("vacio.epub"))
        self.assertIn("VACIO", codes(r))

    def test_text_not_epub(self):
        r = outer.scan_path(self.write("a.txt", b"hola"))
        self.assertEqual(r.verdict, Level.YELLOW)

    def test_text_named_epub(self):
        r = outer.scan_path(self.write("a.epub", b"hola"))
        self.assertEqual(r.verdict, Level.RED)

    def test_good_epub(self):
        p = self.write("ok.epub")
        fabrica.make_epub(p, fabrica.minimal_book())
        r = outer.scan_path(p)
        self.assertEqual(r.kind, "epub")
        self.assertEqual(r.file, p)

    def test_symlink_followed(self):
        target = self.write("real.epub", MACHO)
        link = os.path.join(self.d, "enlace")
        os.symlink(target, link)
        r = outer.scan_path(link)
        self.assertEqual(r.file, link)
        self.assertIn("NO_ES_UN_LIBRO", codes(r))

    def test_missing_file_no_raise(self):
        r = outer.scan_path(os.path.join(self.d, "nada.epub"))
        self.assertEqual(r.verdict, Level.RED)
        self.assertIn("NO_ENCONTRADO", codes(r))
        self.assertIn("se ha movido", r.findings[0].message)

    def test_broken_symlink_is_not_missing(self):
        link = os.path.join(self.d, "roto.epub")
        os.symlink(os.path.join(self.d, "no-existe"), link)
        r = outer.scan_path(link)
        self.assertEqual(r.verdict, Level.RED)
        self.assertNotIn("NO_ENCONTRADO", codes(r))

    def test_exception_fails_closed(self):
        p = self.write("ok.epub")
        fabrica.make_epub(p, fabrica.minimal_book())
        with mock.patch("epubscan.epub.scan_epub", side_effect=RuntimeError):
            r = outer.scan_path(p)
        self.assertEqual(r.verdict, Level.RED)
        self.assertIn("NO_VERIFICADO", codes(r))
        self.assertIn("no lo abras", r.findings[-1].message)

    def test_timeout(self):
        p = self.write("ok.epub")
        fabrica.make_epub(p, fabrica.minimal_book())
        import signal

        before = signal.getsignal(signal.SIGALRM)
        t = time.time()
        with mock.patch("epubscan.epub.scan_epub", side_effect=lambda *a: time.sleep(5)):
            r = outer.scan_path(p, Limits(timeout_s=1))
        self.assertLess(time.time() - t, 3)
        self.assertIn("NO_VERIFICADO", codes(r))
        self.assertIn("tiempo agotado", r.findings[-1].message)
        self.assertIs(signal.getsignal(signal.SIGALRM), before)
        self.assertEqual(signal.alarm(0), 0)

    def test_timeout_not_swallowed_by_content_parser(self):
        p = self.write("ok.epub")
        fabrica.make_epub(p, fabrica.minimal_book())
        from epubscan import content

        orig = content._scan_expat

        def slow(*a, **k):
            try:
                time.sleep(5)
            except Exception:
                pass
            return orig(*a, **k)

        t = time.time()
        with mock.patch("epubscan.content._scan_expat", side_effect=slow):
            r = outer.scan_path(p, Limits(timeout_s=1))
        self.assertLess(time.time() - t, 3)
        self.assertIn("tiempo agotado", r.findings[-1].message)
        self.assertIn("NO_VERIFICADO", codes(r))

    def test_symlink_name_as_given(self):
        target = self.write("real.bin", b"hola")
        link = os.path.join(self.d, "x.epub.app")
        os.symlink(target, link)
        self.assertIn("DOBLE_EXTENSION", codes(outer.scan_path(link)))

    def test_keeps_findings_on_failure(self):
        def boom(path, report, limits):
            report.add(Level.RED, "X", "x")
            raise RuntimeError

        p = self.write("ok.epub")
        fabrica.make_epub(p, fabrica.minimal_book())
        with mock.patch("epubscan.epub.scan_epub", side_effect=boom):
            r = outer.scan_path(p)
        self.assertEqual([f.code for f in r.findings], ["X", "NO_VERIFICADO"])


class TestFinalReview(Base):
    def red(self, r, code="NO_ES_UN_LIBRO"):
        self.assertIn(code, codes(r), r.findings)
        self.assertEqual(r.verdict, Level.RED)

    def test_command_without_shebang(self):
        r = outer.scan_path(self.write("libro.command", b"echo hola\n"))
        self.red(r)
        self.assertIn("(.command)", " ".join(f.message for f in r.findings))

    def test_outer_dangerous_extensions(self):
        for name in ("libro.terminal", "libro.iso", "libro.rar", "libro.webloc", "libro.7z",
                     "libro.mobileconfig", "libro.tar.gz", "libro.SCPT"):
            with self.subTest(name=name):
                self.red(outer.scan_path(self.write(name, b"hola")))

    def test_bidi_name(self):
        r = outer.scan_path(self.write("libro\u202ebupe.txt", b"hola"))
        self.assertEqual(r.verdict, Level.RED)
        self.assertIn("NOMBRE_ENGAÑOSO", codes(r))
        for ch in ("\u2066", "\u200e", "\u200f", "\u061c"):
            with self.subTest(ch=repr(ch)):
                p = self.write(f"x{ch}y.epub")
                fabrica.make_epub(p, fabrica.minimal_book())
                self.assertEqual(outer.scan_path(p).verdict, Level.RED)

    def test_epub_epub_is_not_double_extension(self):
        p = self.write("libro.epub.epub")
        fabrica.make_epub(p, fabrica.minimal_book())
        r = outer.scan_path(p)
        self.assertNotIn("DOBLE_EXTENSION", codes(r))
        self.assertEqual(r.verdict, Level.GREEN, r.findings)

    def test_plain_zip_no_mimetype_warning(self):
        r = outer.scan_path(self.zip_with("a.zip", {"leeme.txt": b"hola"}))
        self.assertNotIn("MIMETYPE", codes(r))

    def test_collect_reports_unreadable_folder(self):
        sub = os.path.join(self.d, "cerrada")
        os.mkdir(sub)
        self.write("b.epub")
        os.chmod(sub, 0)
        try:
            errors = []
            got = outer.collect([self.d], errors)
            self.assertEqual(got, [os.path.join(self.d, "b.epub")])
            self.assertEqual(errors, [sub])
        finally:
            os.chmod(sub, 0o700)


class TestCollect(Base):
    def test_collect(self):
        sub = os.path.join(self.d, "sub")
        os.mkdir(sub)
        self.write("b.epub")
        self.write("sub/a.EPUB")
        self.write("c.txt")
        self.write("libro.epub.crdownload")
        self.write("libro.epub.app")
        self.write("._b.epub")
        os.mkdir(os.path.join(self.d, ".oculta"))
        self.write(".oculta/h.epub")
        os.makedirs(os.path.join(self.d, "Z.app", "Contents"))
        loose = self.write("suelto.pdf")
        got = outer.collect([self.d, loose])
        self.assertEqual(
            got,
            [
                os.path.join(self.d, "Z.app"),
                os.path.join(self.d, "b.epub"),
                os.path.join(self.d, "libro.epub.app"),
                os.path.join(self.d, "libro.epub.crdownload"),
                os.path.join(sub, "a.EPUB"),
                loose,
            ],
        )

    def test_symlink_dir_not_followed(self):
        other = tempfile.mkdtemp(dir=self.d)
        self.write(os.path.join(os.path.basename(other), "x.epub"))
        root = os.path.join(self.d, "root")
        os.mkdir(root)
        os.symlink(other, os.path.join(root, "enlace"))
        self.assertEqual(outer.collect([root]), [])


class TestOrigin(Base):
    def test_new_file(self):
        self.assertEqual(outer.read_origin(self.write("a.epub")), [])

    def test_parse(self):
        out = b'(\n    "https://a",\n    "https://b"\n)'
        with mock.patch("subprocess.run") as run:
            run.return_value = mock.Mock(returncode=0, stdout=out)
            self.assertEqual(outer.read_origin(self.write("a")), ["https://a", "https://b"])
            run.return_value = mock.Mock(returncode=0, stdout=b"(null)")
            self.assertEqual(outer.read_origin(self.write("a")), [])
            run.side_effect = OSError
            self.assertEqual(outer.read_origin(self.write("a")), [])


if __name__ == "__main__":
    unittest.main()
