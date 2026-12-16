import os
import tempfile
import unittest
import zipfile
from unittest import mock

from epubscan.limits import Limits
from epubscan.model import Level, Report
from epubscan import zipcheck
from tests.fabrica import make_epub, minimal_book


def codes(report):
    return [(f.level, f.code) for f in report.findings]


class ZipCheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "l.epub")
        self.lim = Limits()

    def run_check(self, limits=None):
        limits = limits or self.lim
        rep = Report("l.epub", "zip", [], "")
        zf = zipcheck.open_zip(self.path, rep, limits)
        self.assertIsNotNone(zf)
        self.addCleanup(zf.close)
        return rep, zipcheck.check_structure(zf, self.path, rep, limits), zf

    def test_minimal_book_clean(self):
        make_epub(self.path, minimal_book())
        rep, infos, _ = self.run_check()
        self.assertEqual(rep.findings, [])
        self.assertEqual(len(infos), 6)

    def test_dangerous_names(self):
        for name in ("../../evil.txt", "/abs.txt", "a\\b.txt", "C:x.txt", "a/../b", "a\x01b", "a\x85b", "cap\u202etxt.exe", "a\u2066b", "a\u2028b"):
            with self.subTest(name=name):
                files = minimal_book()
                files[name] = b"x"
                make_epub(self.path, files)
                rep, infos, _ = self.run_check()
                self.assertIn((Level.RED, "RUTA_PELIGROSA"), codes(rep))
                self.assertNotIn(name, [i.filename for i in infos])

    def test_symlink(self):
        zi = zipfile.ZipInfo("OEBPS/link")
        zi.external_attr = 0o120777 << 16
        make_epub(self.path, minimal_book(), raw_infos=[(zi, b"/etc/passwd")])
        rep, infos, _ = self.run_check()
        self.assertIn((Level.RED, "ENLACE_SIMBOLICO"), codes(rep))
        self.assertNotIn("OEBPS/link", [i.filename for i in infos])

    def test_ratio_bomb(self):
        files = minimal_book()
        files["OEBPS/zeros.bin"] = b"\0" * (20 * 2**20)
        make_epub(self.path, files)
        rep, infos, _ = self.run_check()
        self.assertIn((Level.RED, "BOMBA_ZIP"), codes(rep))
        self.assertEqual(infos, [])

    def test_total_and_count_bombs(self):
        make_epub(self.path, minimal_book())
        rep, infos, _ = self.run_check(Limits(max_total_bytes=10))
        self.assertIn((Level.RED, "BOMBA_ZIP"), codes(rep))
        self.assertEqual(infos, [])
        rep, infos, _ = self.run_check(Limits(max_entries=2))
        self.assertIn((Level.RED, "BOMBA_ZIP"), codes(rep))
        self.assertEqual(infos, [])

    def test_lying_header_read_entry(self):
        zi = zipfile.ZipInfo("OEBPS/big.bin")
        make_epub(self.path, minimal_book(), raw_infos=[(zi, os.urandom(2**20))])
        lim = Limits(max_entry_bytes=1024)
        rep = Report("l.epub", "zip", [], "")
        zf = zipcheck.open_zip(self.path, rep, lim)
        self.addCleanup(zf.close)
        info = zf.getinfo("OEBPS/big.bin")
        with self.assertRaises(zipcheck.TooLarge):
            zipcheck.read_entry(zf, info, lim, [10**9])

    def test_budget_exhausted_and_decrements(self):
        make_epub(self.path, minimal_book())
        rep, infos, zf = self.run_check()
        info = zf.getinfo("OEBPS/estilo.css")
        budget = [10**6]
        data = zipcheck.read_entry(zf, info, self.lim, budget)
        self.assertEqual(budget[0], 10**6 - len(data))
        with self.assertRaises(zipcheck.TooLarge):
            zipcheck.read_entry(zf, info, self.lim, [3])

    def test_prepended_executable(self):
        make_epub(self.path, minimal_book(), prepend=b"\xcf\xfa\xed\xfe" + b"\0" * 100)
        rep, infos, _ = self.run_check()
        self.assertIn((Level.RED, "DATOS_PREVIOS_EJECUTABLES"), codes(rep))
        self.assertEqual(len(infos), 6)

    def test_prepended_other(self):
        make_epub(self.path, minimal_book(), prepend=b"hola mundo\n")
        rep, _, _ = self.run_check()
        self.assertIn((Level.YELLOW, "DATOS_PREVIOS"), codes(rep))

    def test_mimetype_problems(self):
        make_epub(self.path, minimal_book(), mimetype=None)
        rep, _, _ = self.run_check()
        self.assertIn((Level.YELLOW, "MIMETYPE"), codes(rep))
        make_epub(self.path, minimal_book(), mimetype=b"text/plain")
        rep, _, _ = self.run_check()
        self.assertIn((Level.YELLOW, "MIMETYPE"), codes(rep))

    def test_mimetype_correct_but_not_first_is_ok(self):
        files = minimal_book()
        files["mimetype"] = b"application/epub+zip"
        make_epub(self.path, files, mimetype=None)
        rep, _, _ = self.run_check()
        self.assertNotIn("MIMETYPE", {f.code for f in rep.findings})
        files["mimetype"] = b"text/plain"
        make_epub(self.path, files, mimetype=None)
        rep, _, _ = self.run_check()
        self.assertIn((Level.YELLOW, "MIMETYPE"), codes(rep))

    def test_encrypted_excluded(self):
        zi = zipfile.ZipInfo("OEBPS/secreto.xhtml")
        zi.flag_bits = 1
        make_epub(self.path, minimal_book(), raw_infos=[(zi, b"x")])
        rep, infos, _ = self.run_check()
        self.assertIn((Level.YELLOW, "ZIP_CIFRADO"), codes(rep))
        self.assertNotIn("OEBPS/secreto.xhtml", [i.filename for i in infos])

    def test_encrypted_dangerous_name_is_red(self):
        for name in ("OEBPS/setup.exe", "OEBPS/Libro.app/Contents/x", "OEBPS/x.command"):
            with self.subTest(name=name):
                zi = zipfile.ZipInfo(name)
                zi.flag_bits = 1
                make_epub(self.path, minimal_book(), raw_infos=[(zi, b"x")])
                rep, infos, _ = self.run_check()
                self.assertIn((Level.RED, "ARCHIVO_PELIGROSO"), codes(rep))
                self.assertNotIn(name, [i.filename for i in infos])

    def test_plain_zip_skips_mimetype(self):
        make_epub(self.path, minimal_book(), mimetype=None)
        rep = Report("l.epub", "zip", [], "")
        zf = zipcheck.open_zip(self.path, rep, self.lim)
        self.addCleanup(zf.close)
        zipcheck.check_structure(zf, self.path, rep, self.lim, epub=False)
        self.assertNotIn((Level.YELLOW, "MIMETYPE"), codes(rep))

    def test_duplicate_reported_once(self):
        zis = [(zipfile.ZipInfo("OEBPS/dup.txt"), b"a"), (zipfile.ZipInfo("OEBPS/dup.txt"), b"b")]
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            make_epub(self.path, minimal_book(), raw_infos=zis + [(zipfile.ZipInfo("OEBPS/dup.txt"), b"c")])
        rep, infos, _ = self.run_check()
        self.assertEqual(codes(rep).count((Level.YELLOW, "NOMBRE_DUPLICADO")), 1)
        self.assertEqual([i.filename for i in infos].count("OEBPS/dup.txt"), 3)

    def test_long_comment(self):
        make_epub(self.path, minimal_book())
        with zipfile.ZipFile(self.path, "a") as zf:
            zf.comment = b"x" * 2000
        rep, _, _ = self.run_check()
        self.assertIn((Level.YELLOW, "COMENTARIO_ZIP"), codes(rep))

    def test_truncated_unreadable(self):
        make_epub(self.path, minimal_book())
        size = os.path.getsize(self.path)
        with open(self.path, "r+b") as fh:
            fh.truncate(size // 2)
        rep = Report("l.epub", "zip", [], "")
        self.assertIsNone(zipcheck.open_zip(self.path, rep, self.lim))
        self.assertEqual(codes(rep), [(Level.RED, "ZIP_ILEGIBLE")])

    def test_fatal_errors_propagate(self):
        make_epub(self.path, minimal_book())
        for exc in (RecursionError, MemoryError):
            with mock.patch("zipfile.ZipFile", side_effect=exc):
                with self.assertRaises(exc):
                    zipcheck.open_zip(self.path, Report("x", "zip", [], ""), self.lim)

    def test_recursion_in_mimetype_propagates(self):
        make_epub(self.path, minimal_book())
        rep = Report("l.epub", "zip", [], "")
        zf = zipcheck.open_zip(self.path, rep, self.lim)
        self.addCleanup(zf.close)
        with mock.patch.object(zipcheck, "read_entry", side_effect=RecursionError):
            with self.assertRaises(RecursionError):
                zipcheck.check_structure(zf, self.path, rep, self.lim)

    def test_other_fatal_errors_in_mimetype_propagate(self):
        make_epub(self.path, minimal_book())
        rep = Report("l.epub", "zip", [], "")
        zf = zipcheck.open_zip(self.path, rep, self.lim)
        self.addCleanup(zf.close)
        for exc in (MemoryError, RuntimeError):
            with mock.patch.object(zipcheck, "read_entry", side_effect=exc):
                with self.assertRaises(exc):
                    zipcheck.check_structure(zf, self.path, rep, self.lim)

    def test_encrypted_mimetype_is_yellow(self):
        zi = zipfile.ZipInfo("mimetype")
        zi.flag_bits = 1
        make_epub(self.path, minimal_book(), mimetype=None, raw_infos=[(zi, b"application/epub+zip")])
        rep, _, _ = self.run_check()
        self.assertIn((Level.YELLOW, "MIMETYPE"), codes(rep))

    def test_empty_zip_with_executable_prepended(self):
        make_epub(self.path, {}, mimetype=None, prepend=b"\xcf\xfa\xed\xfe" + b"\0" * 100)
        rep, infos, _ = self.run_check()
        self.assertEqual(infos, [])
        self.assertIn((Level.RED, "DATOS_PREVIOS_EJECUTABLES"), codes(rep))

    def test_not_a_zip_and_missing(self):
        with open(self.path, "wb") as fh:
            fh.write(b"no soy zip")
        for p in (self.path, self.path + ".no"):
            rep = Report("x", "zip", [], "")
            self.assertIsNone(zipcheck.open_zip(p, rep, self.lim))
            self.assertEqual(codes(rep), [(Level.RED, "ZIP_ILEGIBLE")])


if __name__ == "__main__":
    unittest.main()
