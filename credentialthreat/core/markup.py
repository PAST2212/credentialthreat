"""Start tags of an HTML page, read in one forward pass.

The scanner needs a few attributes and the inline scripts, not a document tree. html.parser searches the rest of the text
again for every "<" that opens nothing, unless the Python build carries a 2025 fix: 100 KB of "a<b " took over a minute.
It also rejects some markup outright. lxml drops what follows </html> and deeply nested tags on some platforms.
"""

from dataclasses import dataclass
from html import unescape
from html.entities import html5
import re


# Every quantifier is possessive (`*+`): nothing that was read once is read again, so the time is linear in the text.
ATTRIBUTE = (r"[^ \t\n\r\f/>][^ \t\n\r\f/>=]*+"
             r"(?:[ \t\n\r\f]*+=[ \t\n\r\f]*+(?:\"[^\"]*+\"|'[^']*+'|[^ \t\n\r\f>]*+))?+")
TAG = re.compile(rf"<([a-zA-Z][^ \t\n\r\f/>]*+)((?:[ \t\n\r\f/]++|{ATTRIBUTE})*+)>")
ATTRIBUTES = re.compile(r"([^ \t\n\r\f/>][^ \t\n\r\f/>=]*+)"
                        r"(?:[ \t\n\r\f]*+=[ \t\n\r\f]*+(?:\"([^\"]*+)\"|'([^']*+)'|([^ \t\n\r\f>]*+)))?+")
TOKEN = re.compile(r"<(?:!--|!\[CDATA\[|[!?/]|(?=[a-zA-Z]))")
COMMENT_END = re.compile(r"--!?>")
RAW_TEXT_END = {name: re.compile(rf"</{name}(?=[ \t\n\r\f/>])", re.IGNORECASE | re.ASCII) for name in ("script", "style")}
REFERENCE = re.compile(r"&(?:#[0-9]{1,20}|#[xX][0-9a-fA-F]{1,20}|[a-zA-Z][a-zA-Z0-9]*)[;=]?")  # Python refuses to convert endless numbers


@dataclass(frozen=True)
class Tag:
    name: str
    attrs: dict[str, str]
    text: str | None = None  # the text of a script or style element


def _decode(match: re.Match) -> str:
    """A character reference in an attribute. As in a browser, `&copy` in `?a=1&copy=3` is none."""
    reference = match.group()
    if reference.startswith("&#") or reference[1:] in html5:
        return unescape(reference)
    return reference


def _attributes(text: str) -> dict[str, str]:
    attributes: dict[str, str] = {}
    for name, *values in ATTRIBUTES.findall(text):
        attributes.setdefault(name.lower(), REFERENCE.sub(_decode, "".join(values)))
    return attributes


def find_tags(text: str, names) -> list[Tag]:
    """The start tags with one of the given names, in document order."""
    names = frozenset(names)
    tags = []
    # Positions behind which a search would run to the end of the text in vain.
    last_comment_end = max(text.rfind("-->"), text.rfind("--!>"))
    last_cdata_end = text.rfind("]]>")
    position = 0
    while token := TOKEN.search(text, position):
        start = token.start()
        if token.group() == "<!--":
            # The end may share its dashes with the start (<!-->). A comment that never ends hides nothing.
            end = COMMENT_END.search(text, start + 2) if start + 2 <= last_comment_end else token
            position = end.end()
        elif token.group() == "<![CDATA[" and start < last_cdata_end:
            position = text.index("]]>", start) + 3
        elif token.group() != "<":  # declaration, processing instruction or end tag
            position = text.find(">", start) + 1
            if not position:
                break
        else:
            tag = TAG.match(text, start)
            if tag is None:  # it runs to the end of the text
                break
            position = tag.end()
            name, attributes = tag[1].lower(), tag[2]
            content = None
            if name in RAW_TEXT_END and not attributes.endswith("/"):
                end = RAW_TEXT_END[name].search(text, position)
                stop = end.start() if end else len(text)
                content = text[position:stop]
                position = stop
            if name in names:
                tags.append(Tag(name, _attributes(attributes), content))
    return tags
