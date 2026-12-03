"""Hand-labeled, inert HTML responses. Scenario labels never enter the HTML."""

from dataclasses import dataclass


RULES = ("assignment", "jwt", "private_key", "aws_keys")


@dataclass(frozen=True)
class Target:
    text: str
    rules: tuple[str, ...]
    example: bool = False  # intentionally published by the fictional owner


@dataclass(frozen=True)
class Page:
    name: str
    html: str
    # Exact half-open offsets in the raw response, assigned while composing the page.
    annotations: tuple[tuple[int, int, Target], ...]


def page(name, *parts):
    html = "<!doctype html><html><body>"
    annotations = []
    for part in parts:
        if isinstance(part, Target):
            start = len(html)
            html += part.text
            annotations.append((start, len(html), part))
        else:
            html += part
    return Page(name, html + "</body></html>", tuple(annotations))


A = ("assignment",)
J = ("jwt",)
P = ("private_key",)
K = ("aws_keys",)

VALUE = "FIXTUREONLY123"
# Deliberately inert shapes. The PEM body decodes to plain text, the JWT
# header specifies a fictional algorithm, and the ID has no associated key.
JWT = "eyJhbGciOiJGSVhUVVJFIn0.eyJ0ZXN0Ijp0cnVlfQ.RklYVFVSRQ"
PEM = "-----BEGIN PRIVATE KEY-----\nRklYVFVSRQ==\n-----END PRIVATE KEY-----"
RSA = PEM.replace("PRIVATE KEY", "RSA PRIVATE KEY")
EC = PEM.replace("PRIVATE KEY", "EC PRIVATE KEY")
OPENSSH = PEM.replace("PRIVATE KEY", "OPENSSH PRIVATE KEY")
# As in a JSON or JavaScript string: each line break is written as a backslash and the letter n.
JSON_PEM = PEM.replace("\n", r"\n")
JSON_EC = EC.replace("\n", r"\n")
JS_RSA_CRLF = RSA.replace("\n", r"\r\n")
# PHP's json_encode also writes / as \/. This body decodes to plain text, too.
PHP_PEM = JSON_PEM.replace("RklYVFVSRQ==", r"RklYVFVSRT8\/Pw==")
ID = "AKIA" + "TEST" * 4

PAGES = (
    page("inline-config", '<script>api_key = "', Target(VALUE, A), '";</script>'),
    page("quoted-config", "<script>client_secret = '", Target("FIXTURETWO", A), "';</script>"),
    page("line-break", '<script>auth_token =\n "', Target(VALUE, A), '";</script>'),
    page("json-config", '<script type="application/json">{"api_key":"', Target(VALUE, A), '"}</script>'),
    page("choice-expression", '<script>name = valid ? "certificate" : "thumbprint";</script>'),
    page("json-translation", '<script type="application/json">{"auth_token_label":"Authentication"}</script>'),
    page("alias-private", '<script>private_key = "', Target(VALUE, A), '";</script>'),
    page("assignment-guide", '<script>api_key = "', Target(VALUE, A, example=True), '";</script>'),
    page("public-key-help", '<pre>public_key = "', Target("PUBLICFIXTURE", A, example=True), '"</pre>'),
    page("debug-option", '<script>app_debug = "DISABLED";</script>'),
    page("log-option", '<script>app_log_level = "CRITICAL";</script>'),
    page("unequal-quotes", """<script>api_key = "FIXTUREONLY123';</script>"""),
    page("next-property", '<script>x={withCredentials:this.withCredentials,requestType:"arraybuffer"}</script>'),
    page("cors-keyword", '<script>e.withCredentials="use-credentials"</script>'),
    page("two-assignments", '<script>api_key="', Target(VALUE, A), '"; api_key="', Target(VALUE, A), '";</script>'),
    page("mixed-config", '<pre>api_key="', Target(VALUE, A, example=True),
         '"</pre><script type="application/json">{"client_secret":"', Target(VALUE, A), '"}</script>'),
    page("jwt-script", '<script>const fixture = "', Target(JWT, J), '";</script>'),
    page("jwt-attribute", '<div data-value="', Target(JWT, J), '"></div>'),
    page("jwt-list", '<ul><li>', Target(JWT, J), '</li><li>', Target(JWT, J), '</li></ul>'),
    page("jwt-manual", '<script>const fixture = "', Target(JWT, J, example=True), '";</script>'),
    page("jwt-empty", '<p>JWT example omitted</p>'),
    page("jwt-header-only", '<code>eyJhbGciOiJGSVhUVVJFIn0</code>'),
    # A signed link parameter: base64url JSON {"v":"1"} and two more segments, but no "alg" in the header.
    page("jwt-shaped-link-parameter", '<a href="/item/FIXTURE?dib=eyJ2IjoiMSJ9.RklYVFVSRQ.RklYVFVSRQ&amp;dib_tag=se">item</a>'),
    page("pem-panel", '<pre>', Target(PEM, P), '</pre>'),
    page("pem-rsa", '<textarea>', Target(RSA, P), '</textarea>'),
    page("pem-pair", '<pre>', Target(PEM, P), '\n', Target(RSA, P), '</pre>'),
    page("pem-manual", '<pre>', Target(PEM, P, example=True), '</pre>'),
    page("pem-crlf", '<pre>', Target(PEM.replace('\n', '\r\n'), P), '</pre>'),
    page("pem-crossed-a", '<pre>', RSA.replace("END RSA PRIVATE", "END PRIVATE"), '</pre>'),
    page("pem-crossed-b", '<pre>', PEM.replace("END PRIVATE", "END RSA PRIVATE"), '</pre>'),
    page("pem-unclosed", '<pre>-----BEGIN PRIVATE KEY-----\nRklYVFVSRQ==</pre>'),
    page("pem-ec", '<pre>', Target(EC, P), '</pre>'),
    page("pem-openssh", '<pre>', Target(OPENSSH, P), '</pre>'),
    page("pem-crossed-ec", '<pre>', EC.replace("END EC PRIVATE", "END RSA PRIVATE"), '</pre>'),
    page("pem-crossed-openssh", '<pre>', OPENSSH.replace("END OPENSSH PRIVATE", "END PRIVATE"), '</pre>'),
    page("pem-ec-public", '<pre>', EC.replace("PRIVATE", "PUBLIC"), '</pre>'),
    page("pem-json", '<script type="application/json">{"private_key":"', Target(JSON_PEM, P), r'\n"}</script>'),
    page("pem-json-ec", '<script type="application/json">{"private_key":"', Target(JSON_EC, P), r'\n"}</script>'),
    page("pem-js-crlf", "<script>const fixture = '", Target(JS_RSA_CRLF, P), "';</script>"),
    page("pem-json-crossed", '<script type="application/json">{"private_key":"',
         JSON_EC.replace("END EC PRIVATE", "END RSA PRIVATE"), r'\n"}</script>'),
    page("pem-json-public", '<script type="application/json">{"public_key":"',
         JSON_PEM.replace("PRIVATE", "PUBLIC"), r'\n"}</script>'),
    page("pem-php-json", '<script type="application/json">{"private_key":"', Target(PHP_PEM, P), r'\n"}</script>'),
    page("pem-php-json-crossed", '<script type="application/json">{"private_key":"',
         PHP_PEM.replace("END PRIVATE", "END RSA PRIVATE"), r'\n"}</script>'),
    # Code that handles keys but holds none: search patterns and a template.
    page("pem-js-regex", r'<script>const empty = /-----BEGIN PRIVATE KEY-----\s+-----END PRIVATE KEY-----/;</script>'),
    page("pem-js-regex-class",
         r'<script>const body = /-----BEGIN PRIVATE KEY-----[A-Za-z0-9+\/=\n]+-----END PRIVATE KEY-----/;</script>'),
    page("pem-js-template", r'<script>const text = `-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----`;</script>'),
    page("id-panel", '<span>', Target(ID, K), '</span>'),
    page("id-attribute", '<div data-id="', Target(ID, K), '"></div>'),
    page("id-list", '<ul><li>', Target(ID, K), '</li><li>', Target(ID, K), '</li></ul>'),
    page("id-manual", '<span>', Target(ID, K, example=True), '</span>'),
    page("id-empty", '<p>identifier withheld</p>'),
    page("id-truncated", '<code>', ID[:9], '</code>'),
    page("id-presigned-url", '<img src="https://fixture.invalid/a.png?X-Amz-Algorithm=AWS4-HMAC-SHA256&amp;X-Amz-Credential=',
         ID, '%2F20260101%2Feu-west-1%2Fs3%2Faws4_request&amp;X-Amz-Signature=FIXTURE">'),
    page("same-position", '<script>api_key="', Target(ID, ("assignment", "aws_keys")), '";</script>'),
    page("empty-page", ""),
    page("ordinary-text", "<p>Account settings are available in the menu.</p>"),
    page("mixed-script", '<script>app_debug="DISABLED"; api_key="', Target(VALUE, A),
         '"; const note="', Target(JWT, J, example=True), '";</script>'),
)
