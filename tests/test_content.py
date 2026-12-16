import struct
import time
import unittest
import zlib

from epubscan.content import BENIGN_EXT, DANGEROUS_EXT, LEFTOVER_NAMES, scan_entry
from epubscan.model import Level, Report

MACHO = b"\xcf\xfa\xed\xfe" + b"\x00" * 100
PNG_HDR = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR"


def png(w, h):
    return PNG_HDR + struct.pack(">II", w, h) + b"\x08\x02\x00\x00\x00" + b"\x00" * 8


def scan(name, data, **kw):
    r = Report("x.epub", "epub", [])
    scan_entry(name, data if isinstance(data, bytes) else data.encode(), r, **kw)
    return r


def codes(r):
    return {f.code for f in r.findings}


def xhtml(body, head=""):
    return f'<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><head>{head}</head><body>{body}</body></html>'


class MarkupTests(unittest.TestCase):
    def check(self, body, code, head=""):
        r = scan("OEBPS/a.xhtml", xhtml(body, head))
        self.assertIn(code, codes(r), body)
        return r

    def test_script(self):
        self.check("<script>x()</script>", "JAVASCRIPT")

    def test_namespaced_script(self):
        self.check('<svg:script xmlns:svg="http://www.w3.org/2000/svg">x</svg:script>', "JAVASCRIPT")

    def test_event_attr(self):
        self.check('<img onerror="x"/>', "JAVASCRIPT")

    def test_obfuscated_javascript_href(self):
        self.check('<a href=" JaVa\tScript:x">a</a>', "JAVASCRIPT")

    def test_charref_javascript_href(self):
        self.check('<a href="&#106;avascript:x">a</a>', "JAVASCRIPT")

    def test_data_html(self):
        self.check('<a href="data:text/html,hi">a</a>', "JAVASCRIPT")

    def test_iframe(self):
        r = self.check("<iframe src='a'/>", "CONTENIDO_EMBEBIDO")
        self.assertEqual(r.verdict, Level.RED)

    def test_remote_img(self):
        r = self.check('<img src="https://tracker.example/p.gif"/>', "RECURSO_REMOTO")
        f = [f for f in r.findings if f.code == "RECURSO_REMOTO"][0]
        self.assertIn("tracker.example", f.message)
        self.assertEqual(f.path, "OEBPS/a.xhtml")

    def test_remote_hosts_aggregated_and_capped(self):
        body = "".join(f'<img src="http://h{i}.example/a.png"/>' for i in range(7))
        r = scan("a.xhtml", xhtml(body))
        remote = [f for f in r.findings if f.code == "RECURSO_REMOTO"]
        self.assertEqual(len(remote), 1)
        self.assertIn("y 2 más", remote[0].message)

    def test_link_a_href_is_clean(self):
        self.assertEqual(scan("a.xhtml", xhtml('<a href="https://www.example.com">x</a>')).findings, [])

    def test_style_tag_and_attr(self):
        self.check("", "RECURSO_REMOTO", head="<style>p{background:url(http://x.example/a.png)}</style>")
        self.check('<p style="background:url(//y.example/a)">a</p>', "RECURSO_REMOTO")

    def test_meta_refresh(self):
        self.check("", "RECURSO_REMOTO", head='<meta http-equiv="refresh" content="0; url=http://e.example/"/>')

    def test_cp1252_does_not_crash(self):
        data = b'<?xml version="1.0"?><html><body><p>\x93hola\x94 caf\xe9</p></body></html>'
        self.assertEqual(scan("a.xhtml", data).findings, [])

    def test_entity_declaration(self):
        data = b'<?xml version="1.0"?><!DOCTYPE html [<!ENTITY a "b">]><html><body>&a;</body></html>'
        self.assertIn("XML_ENTIDAD", codes(scan("a.xhtml", data)))


class ResidualTests(unittest.TestCase):
    def test_noscript_trick(self):
        body = '<noscript><p title="</noscript><img src=x onerror=alert(1)>">x</p></noscript>'
        r = scan("a.xhtml", xhtml(body))
        self.assertEqual(r.verdict, Level.RED)
        self.assertIn("CONTENIDO_EMBEBIDO", codes(r))
        self.assertIn("noscript", [f for f in r.findings if f.code == "CONTENIDO_EMBEBIDO"][0].message)

    def test_plain_markup_unaffected(self):
        self.assertEqual(scan("a.xhtml", xhtml("<p>hola</p>")).findings, [])

    def test_utf16_bom_script_with_evil_xml_media_type(self):
        data = b"\xff\xfe" + "<html><script>alert(1)</script></html>".encode("utf-16-le")
        r = scan("a.dat", data, media_type="application/evil+xml")
        self.assertIn("JAVASCRIPT", codes(r))
        self.assertEqual(r.verdict, Level.RED)

    def test_utf16_bom_script_without_media_type(self):
        data = b"\xff\xfe" + "<html><script>alert(1)</script></html>".encode("utf-16-le")
        r = scan("a.dat", data)
        self.assertIn("JAVASCRIPT", codes(r))

    def test_trailing_dot_space_entry_ext(self):
        self.assertEqual(scan("a/run.command ", b"echo").verdict, Level.RED)
        self.assertEqual(scan("a/run.sh.", b"echo").verdict, Level.RED)


class CssTests(unittest.TestCase):
    def test_remote_url_and_import(self):
        self.assertIn("RECURSO_REMOTO", codes(scan("a.css", "p{background:url(http://x.example/a.png)}")))
        self.assertIn("RECURSO_REMOTO", codes(scan("a.css", '@import "https://x.example/a.css";')))

    def test_js_patterns(self):
        for css in ("p{width:expression(alert(1))}", "p{behavior:url(x.htc)}", "p{-moz-binding:x}",
                    "p{background:JavaScript:x}"):
            self.assertIn("JAVASCRIPT", codes(scan("a.css", css)), css)

    def test_comments_stripped_and_scroll_behavior_ok(self):
        self.assertEqual(scan("a.css", "/* url(http://x.example/a) expression( */ p{scroll-behavior:smooth}").findings, [])


class FileTypeTests(unittest.TestCase):
    def test_dangerous_ext(self):
        r = scan("OEBPS/setup.exe", b"hello")
        self.assertEqual(codes(r), {"ARCHIVO_PELIGROSO"})
        self.assertIn("setup.exe", r.findings[0].message)

    def test_disguised_executable(self):
        self.assertEqual(codes(scan("OEBPS/foto.jpg", MACHO)), {"EJECUTABLE_DISFRAZADO"})

    def test_nested_zip(self):
        self.assertIn("ARCHIVO_PELIGROSO", codes(scan("OEBPS/a.dat.png", b"PK\x03\x04" + b"0" * 30)))

    def test_mismatch_and_obfuscated(self):
        self.assertEqual(codes(scan("OEBPS/foto.jpg", b"solo texto")), {"TIPO_NO_COINCIDE"})
        self.assertEqual(scan("OEBPS/f.ttf", b"solo texto", obfuscated=True).findings, [])

    def test_font_flavours_mixed(self):
        self.assertEqual(scan("f.ttf", b"OTTO" + b"\x00" * 20).findings, [])

    def test_leftover_names(self):
        self.assertEqual(scan("OEBPS/.DS_Store", b"\x00\x00\x00\x01Bud1").findings, [])
        self.assertEqual(scan("Thumbs.db", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1").findings, [])

    def test_unknown_ext(self):
        self.assertEqual(codes(scan("notas.xyz", b"hola")), {"TIPO_DESCONOCIDO"})

    def test_mimetype_ok(self):
        self.assertEqual(scan("mimetype", b"application/epub+zip").findings, [])

    def test_png_anomalous(self):
        self.assertEqual(codes(scan("a.png", png(50000, 1))), {"IMAGEN_ANOMALA"})
        self.assertEqual(codes(scan("a.png", png(0, 5))), {"IMAGEN_ANOMALA"})
        self.assertEqual(scan("a.png", png(100, 100)).findings, [])

    def test_constants(self):
        self.assertIn(".exe", DANGEROUS_EXT)
        self.assertIn(".png", BENIGN_EXT)
        self.assertIn("Thumbs.db", LEFTOVER_NAMES)


class ReviewFixTests(unittest.TestCase):
    def has(self, name, data, code):
        self.assertIn(code, codes(scan(name, data)), data)

    def test_rcdata_probes(self):
        for body in ("<title><script>a()</script></title>",
                     "<title><img onerror='x' src='a'/></title>"):
            self.has("a.xhtml", xhtml("", body), "JAVASCRIPT")
        self.has("a.xhtml", xhtml("<textarea><iframe src='a'/></textarea>"), "CONTENIDO_EMBEBIDO")

    def test_utf16_with_bom(self):
        doc = xhtml("<script>x()</script>").replace('<?xml version="1.0"?>', "")
        for enc in ("utf-16-le", "utf-16-be"):
            bom = b"\xff\xfe" if enc.endswith("le") else b"\xfe\xff"
            self.has("a.xhtml", bom + doc.encode(enc), "JAVASCRIPT")
        self.has("a.xhtml", doc.encode("utf-16"), "JAVASCRIPT")

    def test_declared_encoding_and_nul(self):
        data = '<?xml version="1.0" encoding="iso-8859-1"?><html><body><script>é</script></body></html>'
        self.has("a.xhtml", data.encode("latin-1"), "JAVASCRIPT")
        self.has("a.xhtml", b"<h\x00t\x00m\x00l\x00>\x00", "CONTENIDO_NO_ANALIZABLE")

    def test_meta_refresh_forms(self):
        for content in ("0; url=http://e.example/", "0;http://e.example/"):
            self.has("a.xhtml", xhtml("", f'<meta http-equiv="refresh" content="{content}"/>'), "RECURSO_REMOTO")
        for content in ("0; url=javascript:x()", "0;JavaScript:x()"):
            self.has("a.xhtml", xhtml("", f'<meta http-equiv="refresh" content="{content}"/>'), "JAVASCRIPT")
        self.assertEqual(scan("a.xhtml", xhtml("", '<meta http-equiv="refresh" content="30"/>')).findings, [])

    def test_svg_animation_and_data_urls(self):
        self.has("a.svg", '<svg xmlns="http://www.w3.org/2000/svg"><a><set attributeName="href" to="javascript:x()"/></a></svg>', "JAVASCRIPT")
        self.has("a.xhtml", xhtml('<animate values="a;javascript:x()"/>'), "JAVASCRIPT")
        for u in ("data:image/svg+xml,<svg/>", "data:application/xhtml+xml,x"):
            self.has("a.xhtml", xhtml(f'<a href="{u}">a</a>'), "JAVASCRIPT")

    def test_use_and_background_remote(self):
        self.has("a.svg", '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><use xlink:href="http://u.example/a.svg#b"/></svg>', "RECURSO_REMOTO")
        self.has("a.xhtml", xhtml('<table background="https://b.example/x.png"/>'), "RECURSO_REMOTO")

    def test_bare_dotted_name(self):
        self.assertEqual(codes(scan(".exe", b"hola")), {"ARCHIVO_PELIGROSO"})

    def test_adversarial_input_is_fast(self):
        for chunk in (b"url(" + b" " * 1000, b"url(" , b"@import" + b" " * 500, b"/*", b"expression" + b" " * 500,
                      b"url(\"" + b" " * 500, b"behavior" + b" " * 500):
            data = (chunk * (1_000_000 // len(chunk)))[:1_000_000]
            for name in ("a.css", "a.xhtml"):
                payload = data if name == "a.css" else b"<style>" + data + b"</style>"
                t = time.monotonic()
                scan(name, payload)
                self.assertLess(time.monotonic() - t, 1.0, (chunk[:12], name))
        t = time.monotonic()
        scan("a.css", b"url(" + b" " * 1_000_000)
        self.assertLess(time.monotonic() - t, 1.0)


class InertScriptTests(unittest.TestCase):
    NAMES = frozenset({"OEBPS/toc.xhtml", "OEBPS/js/hay.js", "js/otro.js"})

    def run_doc(self, body, names=NAMES, name="OEBPS/toc.xhtml", head=""):
        return scan(name, xhtml(body, head), names=names)

    def only(self, r, level, code):
        self.assertEqual({(f.level, f.code) for f in r.findings}, {(level, code)}, r.findings)

    def test_missing_local_src_empty_body_is_yellow(self):
        for tag in ('<script src="../js/kobo.js" type="text/javascript"></script>',
                    '<script src="../js/kobo.js">  \n </script>',
                    '<script src="../js/kobo.js"/>',
                    '<script src="%2e%2e/js/kobo.js#x"></script>'):
            r = self.run_doc("", head=tag)
            self.only(r, Level.YELLOW, "SCRIPT_INERTE")
            self.assertIn("no existe dentro del libro", r.findings[0].message)

    def test_src_present_in_book_is_red(self):
        r = self.run_doc("", head='<script src="js/hay.js"></script>')
        self.assertIn((Level.RED, "JAVASCRIPT"), {(f.level, f.code) for f in r.findings})
        r = self.run_doc("", head='<script src="../js/otro.js"></script>')
        self.assertIn("JAVASCRIPT", codes(r))

    def test_inline_code_is_red(self):
        r = self.run_doc("", head='<script src="../js/kobo.js">x()</script>')
        self.assertIn("JAVASCRIPT", codes(r))
        r = self.run_doc("", head='<script src="../js/kobo.js"><![CDATA[x()]]></script>')
        self.assertIn("JAVASCRIPT", codes(r))
        r = self.run_doc("", head='<script>x()</script>')
        self.assertIn("JAVASCRIPT", codes(r))

    def test_non_local_src_is_red(self):
        for src in ("http://a.example/x.js", "https://a.example/x.js", "//a.example/x.js",
                    "data:text/javascript,x()", "javascript:x()", "file:///x.js",
                    "../../../x.js", ""):
            r = self.run_doc("", head=f'<script src="{src}"></script>')
            self.assertIn("JAVASCRIPT", codes(r), src)
            self.assertNotIn("SCRIPT_INERTE", codes(r), src)

    def test_names_unknown_is_red(self):
        r = scan("OEBPS/toc.xhtml", xhtml("", '<script src="../js/kobo.js"></script>'))
        self.assertIn("JAVASCRIPT", codes(r))
        self.assertNotIn("SCRIPT_INERTE", codes(r))

    def test_other_js_rules_still_red(self):
        r = self.run_doc('<p onclick="x()">a</p>', head='<script src="../js/kobo.js"></script>')
        self.assertIn("JAVASCRIPT", codes(r))

    def test_svg_script_variant(self):
        svg = '<svg:script xmlns:svg="http://www.w3.org/2000/svg" src="../js/kobo.js"></svg:script>'  # sólo src
        self.only(self.run_doc(svg), Level.YELLOW, "SCRIPT_INERTE")

    def assert_red(self, body="", head="", names=None):
        r = self.run_doc(body, head=head, **({"names": names} if names else {}))
        self.assertIn((Level.RED, "JAVASCRIPT"), {(f.level, f.code) for f in r.findings}, head + body)
        self.assertNotIn("SCRIPT_INERTE", codes(r), head + body)

    def test_svg_script_href_is_red(self):
        ns = 'xmlns:svg="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"'
        self.assert_red(f'<svg:script {ns} src="nope.js" xlink:href="js/hay.js"></svg:script>')
        self.assert_red(f'<svg:script {ns} href="js/hay.js"></svg:script>')
        self.assert_red(f'<svg:script {ns} src="nope.js" href="nope2.js"></svg:script>')

    def test_prefixed_or_duplicate_src_is_red(self):
        self.assert_red(head='<script xmlns:x="urn:x" x:src="nope.js" src="js/hay.js"></script>')
        self.assert_red(head='<script xmlns:x="urn:x" src="nope.js" x:src="js/hay.js"></script>')
        self.assert_red(head='<script xmlns:x="urn:x" x:src="nope.js"></script>')
        self.assert_red(head='<script src="nope.js" SRC="js/hay.js"></script>')

    def test_base_makes_script_red(self):
        s = '<script src="nope.js"></script>'
        self.assert_red(head='<base href="js/"/>' + s)
        self.assert_red(head=s + '<base href="js/"/>')
        self.assert_red(head=s, body='<p xml:base="js/">a</p>')

    def test_case_insensitive_lookup(self):
        self.assert_red(head='<script src="JS/HAY.JS"></script>')
        self.assert_red(head='<script src="js/Hay.js"></script>')

    def test_encoded_tricks_are_red(self):
        for src in ("js%5Chay.js", "%2Fjs/x.js", "%5Cjs", "a%00b.js", "a%0Ab.js", "%2e%2e/%2e%2e/x.js"):
            self.assert_red(head=f'<script src="{src}"></script>')

    def test_inert_plus_inline_script_is_red(self):
        r = self.run_doc("", head='<script src="nope.js"></script><script>x()</script>')
        self.assertEqual(r.verdict, Level.RED)
        self.assertIn("JAVASCRIPT", codes(r))

    def test_unclosed_script_is_red(self):
        r = scan("OEBPS/a.xhtml", '<html><head><script src="../js/k.js"></head><body>x</body></html>',
                 names=self.NAMES)
        self.assertIn("JAVASCRIPT", codes(r))

    def test_nfc_names(self):
        import unicodedata
        nfd = unicodedata.normalize("NFD", "OEBPS/js/ñ.js")
        nfc = unicodedata.normalize("NFC", nfd)
        r = scan("OEBPS/a.xhtml", xhtml("", f'<script src="js/{nfd.rsplit("/",1)[1]}"></script>'),
                 names=frozenset({nfc}))
        self.assertIn("JAVASCRIPT", codes(r))


if __name__ == "__main__":
    unittest.main()


class FinalReviewTests(unittest.TestCase):
    """Revisión final: marcado por contenido/media-type, XSLT, red de seguridad, entidades."""
    SCRIPT = xhtml("<script>x()</script>")
    NAMES = frozenset({"OEBPS/a.xhtml"})

    def red(self, r, code="JAVASCRIPT"):
        self.assertIn(code, codes(r), r.findings)
        self.assertEqual(r.verdict, Level.RED)

    def test_markup_by_content_in_non_markup_ext(self):
        for ext in (".txt", ".css", ".mp3", ".m4a", ".mp4", ".xpgt", ".pls"):
            with self.subTest(ext=ext):
                self.red(scan("OEBPS/cap2" + ext, self.SCRIPT))

    def test_plain_text_with_lt_is_markup(self):
        self.red(scan("OEBPS/cap2.txt", "hola <script>x()</script>"))

    def test_css_still_scanned_as_css(self):
        self.red(scan("OEBPS/e.css", "p { background: url(javascript:x) }"))
        self.assertEqual(scan("OEBPS/e.css", "p > a { margin: 0 }").findings, [])

    def test_markup_by_media_type(self):
        # Contenido no reconocible como texto: sólo el media-type del OPF lo delata.
        data = b"ID3\xff\xfe\x81" + b"<script>x()</script>"
        self.assertNotIn("JAVASCRIPT", codes(scan("OEBPS/a.mp3", data)))
        for mt in ("application/xhtml+xml", "text/html", "image/svg+xml", "application/xml",
                   "text/xml", "application/smil+xml", "application/x-dtbncx+xml",
                   " Application/XHTML+XML; charset=utf-8"):
            with self.subTest(mt=mt):
                self.red(scan("OEBPS/a.mp3", data, media_type=mt))
        self.assertNotIn("JAVASCRIPT", codes(scan("OEBPS/a.mp3", data, media_type="audio/mpeg")))

    def test_xslt_processing_instruction(self):
        doc = ('<?xml version="1.0"?><?xml-stylesheet type="text/xsl" href="t.xsl"?>'
               '<html xmlns="http://www.w3.org/1999/xhtml"><body><p>a</p></body></html>')
        self.red(scan("OEBPS/a.xhtml", doc))
        # Con la pasada XML rota, la pasada HTML también lo ve.
        self.red(scan("OEBPS/a.xhtml", '<?xml-stylesheet type="application/xslt+xml" href="t"?><p>&</p></x>'))
        self.red(scan("OEBPS/a.xhtml", '<?xml-stylesheet\thref="t.XSL"?><p>&</p></x>'))

    def test_css_stylesheet_pi_is_fine(self):
        doc = ('<?xml version="1.0"?><?xml-stylesheet type="text/css" href="e.css"?>'
               '<html xmlns="http://www.w3.org/1999/xhtml"><body><p>a</p></body></html>')
        self.assertEqual(scan("OEBPS/a.xhtml", doc).findings, [])

    def test_xslt_namespace(self):
        doc = ('<?xml version="1.0"?><x:stylesheet version="1.0" '
               'xmlns:x="http://www.w3.org/1999/XSL/Transform"><x:template match="/"/></x:stylesheet>')
        self.red(scan("OEBPS/a.xml", doc))

    def test_backstop_html_comment_trick(self):
        body = "<!--><script>x()</script>-->"
        doc = f"<html><head><title>t</title></head><body>{body}<p>&</p></x></body></html>"
        self.red(scan("OEBPS/a.xhtml", doc, names=self.NAMES))

    def test_backstop_noscript_title_trick(self):
        doc = ('<html><body><noscript><p title="</noscript><script>x()</script>">'
               '</p></noscript><p>&</p></x></body></html>')
        self.red(scan("OEBPS/a.xhtml", doc, names=self.NAMES))

    def test_backstop_does_not_break_inert_script(self):
        doc = xhtml("<p>a</p>", '<script type="text/javascript" src="../js/kobo.js"></script>')
        r = scan("OEBPS/Text/a.xhtml", doc, names=frozenset({"OEBPS/Text/a.xhtml"}))
        self.assertEqual({(f.level, f.code) for f in r.findings}, {(Level.YELLOW, "SCRIPT_INERTE")})

    def test_backstop_inert_plus_hidden_script(self):
        doc = ('<html><head><script src="../js/kobo.js"></script></head>'
               '<body><!--><script>x()</script>--><p>&</p></x></body></html>')
        self.red(scan("OEBPS/Text/a.xhtml", doc, names=frozenset({"OEBPS/Text/a.xhtml"})))

    def test_entity_in_encoding_expat_cannot_read(self):
        for enc in ("shift_jis", "euc-jp", "gb2312"):
            with self.subTest(enc=enc):
                doc = (f'<?xml version="1.0" encoding="{enc}"?>\n'
                       '<!DOCTYPE html [<!ENTITY a "aaaa">]>\n'
                       '<html xmlns="http://www.w3.org/1999/xhtml"><body><p>&a;</p></body></html>')
                r = scan("OEBPS/a.xhtml", doc.encode(enc))
                self.red(r, "XML_ENTIDAD")
                self.assertIn("XML_SUBCONJUNTO", codes(r))
                self.assertEqual(sum(f.code == "XML_ENTIDAD" for f in r.findings), 1)

    def test_entity_reported_once_when_expat_sees_it(self):
        doc = ('<?xml version="1.0"?><!DOCTYPE html [<!ENTITY a "b">]>'
               '<html xmlns="http://www.w3.org/1999/xhtml"><body>&a;</body></html>')
        r = scan("OEBPS/a.xhtml", doc)
        self.assertEqual(sum(f.code == "XML_ENTIDAD" for f in r.findings), 1)
        self.assertEqual(sum(f.code == "XML_SUBCONJUNTO" for f in r.findings), 1)

    def test_doctype_regex_is_fast(self):
        t = time.monotonic()
        scan("OEBPS/a.xhtml", "<!DOCTYPE" * 300000 + "<script" * 300000)
        self.assertLess(time.monotonic() - t, 5)
