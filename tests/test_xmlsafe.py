import os
import time
import unittest

from epubscan import xmlsafe
from epubscan.model import Level
from epubscan.xmlsafe import UnsafeXML, parse_tree, scan_xml

XHTML11 = (b'<?xml version="1.0"?>\n<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.1//EN" '
           b'"http://www.w3.org/TR/xhtml11/DTD/xhtml11.dtd">\n'
           b'<html xmlns="http://www.w3.org/1999/xhtml"><body>a&nbsp;b</body></html>')
XXE = (b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
       b'<x>&e;</x>')
OPF = (b'<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" version="3.0">'
       b'<metadata/><manifest/><spine/></package>')


def codes(findings):
    return {f.code for f in findings}


class ScanXmlTests(unittest.TestCase):
    def test_standard_xhtml_with_nbsp_is_clean(self):
        self.assertEqual(scan_xml(XHTML11, "a.xhtml"), [])

    def test_html5_doctype_is_clean(self):
        self.assertEqual(scan_xml(b"<!DOCTYPE html><html/>", "a.xhtml"), [])

    def test_bom_and_leading_whitespace(self):
        self.assertEqual(scan_xml(b"\xef\xbb\xbf  \n" + XHTML11, "a"), [])
        self.assertIn("XML_ENTIDAD", codes(scan_xml(b"\xef\xbb\xbf\n " + XXE, "a")))

    def test_billion_laughs_is_red_and_fast(self):
        lines = ['<!ENTITY lol "lol">']
        for i in range(1, 10):
            prev = "lol" if i == 1 else "lol%d" % (i - 1)
            lines.append('<!ENTITY lol%d "%s">' % (i, ("&%s;" % prev) * 10))
        doc = ('<?xml version="1.0"?><!DOCTYPE lolz [%s]><lolz>&lol9;</lolz>'
               % "".join(lines)).encode()
        t = time.time()
        res = scan_xml(doc, "a.xhtml")
        self.assertLess(time.time() - t, 1)
        ent = [f for f in res if f.code == "XML_ENTIDAD"]
        self.assertEqual(len(ent), 1)
        self.assertEqual(ent[0].level, Level.RED)
        self.assertEqual(ent[0].path, "a.xhtml")

    def test_xxe_is_red(self):
        res = scan_xml(XXE, "a")
        self.assertTrue(res)
        self.assertTrue(all(f.level == Level.RED for f in res))
        self.assertIn("XML_SUBCONJUNTO", codes(res))

    def test_internal_subset_without_entity(self):
        res = scan_xml(b'<!DOCTYPE x [<!ELEMENT x ANY>]><x/>', "a")
        self.assertEqual(codes(res), {"XML_SUBCONJUNTO"})

    def test_external_dtd(self):
        res = scan_xml(b'<!DOCTYPE x SYSTEM "http://evil.example/x.dtd"><x/>', "a")
        self.assertEqual(codes(res), {"XML_DTD_EXTERNA"})
        self.assertEqual(res[0].level, Level.RED)

    def test_nonstandard_public_id(self):
        res = scan_xml(b'<!DOCTYPE x PUBLIC "-//EVIL//DTD//EN" '
                       b'"http://www.w3.org/x.dtd"><x/>', "a")
        self.assertEqual(codes(res), {"XML_DTD_EXTERNA"})

    def test_accepted_system_prefixes(self):
        for url in ("http://www.daisy.org/z3986/2005/ncx-2005-1.dtd",
                    "http://openebook.org/dtds/oeb-1.2/oebpkg12.dtd"):
            doc = ('<!DOCTYPE x SYSTEM "%s"><x/>' % url).encode()
            self.assertEqual(scan_xml(doc, "a"), [], url)

    def test_garbage_never_raises(self):
        for data in (os.urandom(4096), b"", b"\x00\x01\xff", b"hola mundo",
                     b"<a><b></a>", b"\xff\xfe<\x00"):
            self.assertEqual(scan_xml(data, "a"), [])

    def test_unexpected_exception_does_not_escape(self):
        self.assertEqual(scan_xml(None, "a"), [])


class ParseTreeTests(unittest.TestCase):
    def test_valid_opf(self):
        root = parse_tree(OPF)
        self.assertTrue(root.tag.endswith("package"))

    def test_xxe_raises(self):
        with self.assertRaises(UnsafeXML):
            parse_tree(XXE)

    def test_malformed_raises_parse_error(self):
        import xml.etree.ElementTree as ET
        with self.assertRaises(ET.ParseError):
            parse_tree(b"<a><b></a>")

    def test_standard_ids_constant(self):
        self.assertIn("-//W3C//DTD XHTML 1.1//EN", xmlsafe.STANDARD_PUBLIC_IDS)
        self.assertEqual(len(xmlsafe.STANDARD_PUBLIC_IDS), 9)



class FatalErrorsPropagateTests(unittest.TestCase):
    def test_memory_and_recursion_errors_propagate(self):
        import pyexpat
        from unittest import mock
        for exc in (MemoryError, RecursionError):
            with mock.patch.object(pyexpat, "ParserCreate", side_effect=exc):
                with self.assertRaises(exc):
                    scan_xml(OPF, "a.opf")


if __name__ == "__main__":
    unittest.main()
