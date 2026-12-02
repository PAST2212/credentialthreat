import time
import unittest

from credentialthreat.core.fetch import Page
from credentialthreat.core.internallinksearch import ScanerInternalLinks
from credentialthreat.core.networksearch import ScanerNetworkResources
from credentialthreat.core.markup import find_tags
from http_doubles import response, session_returning


PAGE = "https://www.example.com/p/1"


def found(markup):
    """(name, attributes, inline script text) of the tags the scanner reads."""
    return [(tag.name, tag.attrs, tag.text) for tag in find_tags(markup, ("a", "script", "link"))]


class TagTests(unittest.TestCase):
    def test_attributes_are_read_in_every_notation(self):
        cases = {
            '<a href="/q">': {"href": "/q"},
            "<a href='/s'>": {"href": "/s"},
            "<a href=/u>": {"href": "/u"},
            "<a href=/u/>": {"href": "/u/"},
            "<A HREF='/U'>": {"href": "/U"},
            '<a\n\thref\n=\n"/n"\n>': {"href": "/n"},
            '<a title="a > b" href="/gt">': {"title": "a > b", "href": "/gt"},
            "<a title=it's href=/apostrophe>": {"title": "it's", "href": "/apostrophe"},
            '<a class="x"href="/glued">': {"class": "x", "href": "/glued"},
            '<a href="/first" href="/second">': {"href": "/first"},  # as in a browser
            '<a download href="/flag">': {"download": "", "href": "/flag"},
            '<a href="">': {"href": ""},
            "<a/href=/slash>": {"href": "/slash"},
            '<a xlink:href="/x" data-src="/d">': {"xlink:href": "/x", "data-src": "/d"},
            "<a>": {},
        }
        for markup, attrs in cases.items():
            with self.subTest(markup=markup):
                self.assertEqual(found(markup), [("a", attrs, None)])

    def test_character_references_are_decoded_as_a_browser_decodes_attributes(self):
        for written, value in (("/e?a=1&amp;b=2", "/e?a=1&b=2"), ("/e?a=1&copy=3", "/e?a=1&copy=3"), ("/&#47;&#x2F;", "///"),
                               ("/e?x&region=1", "/e?x&region=1"), ("/&copy;", "/©"), ("/&unknown;", "/&unknown;")):
            with self.subTest(written=written):
                self.assertEqual(found(f'<a href="{written}">')[0][1], {"href": value})

    def test_script_text_is_not_searched_for_tags(self):
        for script in ("if(a<b){x='</p><a href=\"/no\">'}", "var t='<script src=\"/no.js\">';", "<!-- import('./m.js') //-->", ""):
            with self.subTest(script=script):
                self.assertEqual(found(f"<script>{script}</SCRIPT ><a href=/after>"),
                                 [("script", {}, script), ("a", {"href": "/after"}, None)])

    def test_an_unclosed_script_holds_the_rest_of_the_page(self):
        self.assertEqual(found("<a href=/1><script>import './m.js'"), [("a", {"href": "/1"}, None), ("script", {}, "import './m.js'")])

    def test_a_script_tag_that_closes_itself_holds_no_text(self):
        # <svg> and XHTML pages write it this way.
        self.assertEqual(found('<script src="/a.js"/><a href=/1>'), [("script", {"src": "/a.js"}, None), ("a", {"href": "/1"}, None)])

    def test_style_text_and_comments_are_not_searched_for_tags(self):
        for skipped in ("<style>a:after{content:'<a href=/no>'}</style>", "<!-- <a href=/no> -->", "<!-- <a href=/no> --!>", "<!-->",
                        "<![CDATA[ <a href=/no> ]]>", "<!doctype html>", "<?php echo 'x' ?>", "<!--[if IE]><script src=/no></script><![endif]-->",
                        "</a href=/no>", "</>", "< a href=/no>", "<1 href=/no>", "<ab href=/no>", "a < b"):
            with self.subTest(skipped=skipped):
                self.assertEqual(found(skipped + "<a href=/yes>"), [("a", {"href": "/yes"}, None)])

    def test_every_part_of_the_document_is_read(self):
        for before in ("<html><body></body></html>", "<div>" * 5000, "<noscript>", "<template>", "<table><tr>", "<frameset>", "\0",
                       "﻿", "<title>", "<textarea>", "<!-- never closed ", "<p title=\"it's\">"):
            with self.subTest(before=before[:30]):
                self.assertEqual(found(before + "<a href=/yes>"), [("a", {"href": "/yes"}, None)])

    def test_a_tag_that_never_ends_is_no_tag(self):
        for markup in ("<a href=/cut", '<a href="/cut', "<a", "<", "<a href=", "<!--", "<!", "<?", "</", "<![CDATA["):
            with self.subTest(markup=markup):
                self.assertEqual(found(markup), [])


class MarkupTests(unittest.TestCase):
    def test_hostile_text_is_read_in_linear_time(self):
        # A text of 40 KB of "a<b " kept one worker busy for 15 s, 100 KB for more than a minute: html.parser searched the
        # rest of the text again for every "<". Python 3.12 has no Windows installer with the corrected parser.
        for unit in ("a<b ", "a<b", "<", "</", "<!", "<?", "<!--", "<!-- --", "<![CDATA[", "<![CDATA[>", "<![", "&", "&a", "<a href='", '<a href="',
                     "<a b='\"", "<a x=", "<a =", "<a / ", "<a \t", "<script>", "<script", "</script", "<style>", "<script></script",
                     "<!---", "<a b", "<a b = ", "a=\"'<a "):
            for kind in ("text/html", "text/plain", "application/json"):
                text = unit * (300_000 // len(unit))
                with self.subTest(unit=unit, kind=kind):
                    scanner = ScanerNetworkResources()
                    started = time.perf_counter()
                    scanner.page_references(PAGE, scanner.parse(Page(PAGE, 200, text, kind)), ["example.com"])
                    self.assertLess(time.perf_counter() - started, 2.0)

    def test_a_hostile_reference_is_resolved_in_linear_time(self):
        for unit in ("?", "/", "\\", "\\/", "?a=", "//", "&", "../", "a:", "%", "#", "@", "[", "\"'"):
            with self.subTest(unit=unit):
                scanner = ScanerNetworkResources()
                page = Page(PAGE, 200, f"<script src='/a{unit * (200_000 // len(unit))}'></script>")
                started = time.perf_counter()
                scanner.page_references(PAGE, scanner.parse(page), ["example.com"])
                self.assertLess(time.perf_counter() - started, 2.0)


class RejectedMarkupTests(unittest.IsolatedAsyncioTestCase):
    async def test_markup_that_html_parser_rejects_costs_neither_links_nor_resources(self):
        for rejected in ("<![a b]]>", "<![%x>", "<![bad x>"):
            with self.subTest(rejected=rejected):
                page = rejected + '<a href="/kontakt">x</a><script src="/app.js"></script>'
                scanner = ScanerInternalLinks(scope=["example.com"])
                links = await scanner._fetch_internal_links("www.example.com", None, {}, session_returning(response(200, page)))
                self.assertEqual(links, {"https://www.example.com/", "https://www.example.com/kontakt"})
                self.assertEqual([item.script_url for item in scanner.resources], ["https://www.example.com/app.js"])


if __name__ == "__main__":
    unittest.main()
