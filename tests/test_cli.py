import json
import os
import subprocess
import sys
import tempfile
import unicodedata
import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from epubscan import cli
from epubscan.model import Level, Report
from epubscan.report import NOTA_FINAL, detail_text, file_line, summary_text
from tests.fabrica import make_epub, minimal_book

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "analizar.py")


class CliTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp.name
        self.addCleanup(self._tmp.cleanup)

    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-I", SCRIPT, *args], cwd=self.tmp,
                              capture_output=True, text=True, encoding="utf-8")

    def book(self, name, files=None):
        return make_epub(os.path.join(self.tmp, name), files or minimal_book())

    def bad_book(self, name="malo.epub"):
        files = minimal_book()
        files["OEBPS/cap1.xhtml"] = (
            b'<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><head><title>x</title>'
            b'</head><body><script>x()</script></body></html>')
        return self.book(name, files)

    def test_accents(self):
        p = self.book("Mi libro con tildes ñáé.epub")
        r = self.run_cli(p)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Mi libro con tildes ñáé.epub", r.stdout)

    def test_odd_names(self):
        for name in ("L'été.epub", 'a "b" $HOME.epub', unicodedata.normalize("NFD", "Canción.epub")):
            with self.subTest(name=name):
                r = self.run_cli(self.book(name))
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(name, r.stdout)

    def test_red_exit_2(self):
        r = self.run_cli(self.bad_book())
        self.assertEqual(r.returncode, 2)
        self.assertIn("🔴", r.stdout)

    def test_droplet_always_zero(self):
        r = self.run_cli("--droplet", self.bad_book())
        self.assertEqual(r.returncode, 0)
        self.assertIn("🔴", r.stdout)
        self.assertIn("archivo(s) analizado(s)", r.stdout)

    def test_droplet_no_paths(self):
        r = self.run_cli("--droplet")
        self.assertEqual(r.returncode, 0)
        self.assertIn("No se ha recibido ningún archivo.", r.stdout)

    def test_no_paths_usage(self):
        r = self.run_cli()
        self.assertEqual(r.returncode, 2)
        self.assertIn("uso:", r.stderr)

    def test_json(self):
        r = self.run_cli("--json", self.bad_book())
        data = json.loads(r.stdout)
        self.assertEqual(data[0]["verdict"], "NO ABRIR")
        self.assertEqual(data[0]["level"], 2)
        self.assertTrue(data[0]["findings"])

    def test_informe_has_note(self):
        dest = os.path.join(self.tmp, "sub", "dir", "informe.txt")
        r = self.run_cli("--informe", dest, self.book("a.epub"))
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(dest, encoding="utf-8") as fh:
            self.assertIn(NOTA_FINAL, fh.read())

    def test_empty_folder(self):
        os.mkdir(os.path.join(self.tmp, "vacia"))
        r = self.run_cli("--droplet", os.path.join(self.tmp, "vacia"))
        self.assertIn("No se encontraron libros EPUB en:", r.stdout)

    def test_unreadable_folder_note(self):
        base = os.path.join(self.tmp, "libros")
        os.mkdir(base)
        self.book(os.path.join("libros", "a.epub"))
        cerradas = [os.path.join(base, n) for n in ("c1", "c2")]
        for c in cerradas:
            os.mkdir(c)
            os.chmod(c, 0)
        try:
            r = self.run_cli(base)
            for c in cerradas:
                self.assertIn(f"No se ha podido leer la carpeta: {c}", r.stdout)
            r = self.run_cli("--droplet", base)
            self.assertIn("No se han podido leer 2 carpetas", r.stdout)
            self.assertNotIn("No se encontraron", r.stdout)
            r = self.run_cli("--droplet", cerradas[0])
            self.assertIn(f"No se ha podido leer la carpeta: {cerradas[0]}", r.stdout)
            self.assertNotIn("No se encontraron", r.stdout)
        finally:
            for c in cerradas:
                os.chmod(c, 0o700)

    def test_counts_line(self):
        r = self.run_cli(self.book("a.epub"))
        self.assertIn("🟢 1  🟡 0  🔴 0", r.stdout)

    def test_summary_truncates(self):
        reports = [Report(f"/x/l{i}.epub", "epub", []) for i in range(30)]
        text = summary_text(reports)
        self.assertLessEqual(len(text.splitlines()), 17)
        self.assertIn("y 15 más", text)

    def test_summary_orders_red_first(self):
        g = Report("/x/g.epub", "epub", [])
        r = Report("/x/r.epub", "epub", [])
        r.add(Level.RED, "X", "mal")
        r.add(Level.YELLOW, "Y", "regular")
        lines = summary_text([g, r]).splitlines()
        self.assertIn("r.epub", lines[1])
        self.assertTrue(lines[1].endswith("mal (+1 más)"))

    def in_proc(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_crash_droplet(self):
        p = self.book("a.epub")
        with mock.patch("epubscan.cli.summary_text", side_effect=RuntimeError):
            code, out, _ = self.in_proc(["--droplet", p])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), cli.FALLO)

    def test_crash_normal(self):
        p = self.book("a.epub")
        with mock.patch("epubscan.cli.outer.scan_path", side_effect=RuntimeError):
            code, out, err = self.in_proc([p])
        self.assertEqual(code, 2)
        self.assertIn("no abras", err)

    def test_surrogate_informe(self):
        dest = os.path.join(self.tmp, "i.txt")
        r = Report("/x/\udcff.epub", "epub", [])
        self.assertIsNone(cli._write_report(detail_text([r]), dest))
        self.assertTrue(os.path.exists(dest))

    def test_report_write_total_failure(self):
        with mock.patch("epubscan.cli._try_write", return_value=False):
            note = cli._write_report("x", "/nope/i.txt")
        self.assertEqual(note, "No se pudo guardar el informe.")

    def test_report_fallback_note(self):
        with mock.patch("epubscan.cli._try_write", side_effect=[False, True]):
            note = cli._write_report("x", "/nope/i.txt")
        self.assertIn("Informe guardado en:", note)

    def test_unknown_option_droplet(self):
        r = self.run_cli("--droplet", "--inf", "x")
        self.assertEqual(r.returncode, 0)
        self.assertIn("no abras", r.stdout)

    def test_unknown_option_normal(self):
        r = self.run_cli("--zzz")
        self.assertEqual(r.returncode, 2)

    def test_double_dash_dash_name(self):
        r = self.run_cli("--", self.book("-raro.epub"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("-raro.epub", r.stdout)
        r = subprocess.run([sys.executable, "-I", SCRIPT, "--", "-raro.epub"], cwd=self.tmp,
                           capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_sanitize(self):
        rep = Report("/x/a\n🟢 falso.epub", "epub", [])
        rep.add(Level.YELLOW, "X", "m\n🟢 falso\x1b[31m", "p\u202eq")
        for text in (file_line(rep, rep.file), summary_text([rep]).split("\n", 1)[1]):
            self.assertEqual(len(text.splitlines()), 1)
            self.assertNotIn("\x1b", text)
        d = detail_text([rep])
        self.assertNotIn("\u202e", d)
        self.assertNotIn("\n🟢 falso", d)
        self.assertIn("\\n", json.dumps(json.loads(__import__("epubscan.report", fromlist=["x"]).to_json([rep]))))

    def test_empty_folders_capped(self):
        for n in ("v1", "v2", "v3"):
            os.mkdir(os.path.join(self.tmp, n))
        r = self.run_cli("--droplet", *[os.path.join(self.tmp, n) for n in ("v1", "v2", "v3")])
        self.assertEqual(r.stdout.count("No se encontraron"), 1)


if __name__ == "__main__":
    unittest.main()
