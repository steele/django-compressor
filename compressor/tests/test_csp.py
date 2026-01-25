"""
Test CSP nonce integration with django-compressor.

This module provides integration tests for CSP nonce support with:
- Django 6.0+ native CSP support (context-based nonces)
- django-csp middleware (request.csp_nonce)
- Pre-Django 6 without django-csp (no nonce support)
"""

import copy

from django import VERSION as DJANGO_VERSION
from django.conf import settings
from django.template.response import TemplateResponse
from django.test import Client, TestCase, modify_settings, override_settings
from django.test.html import parse_html, Element
from django.urls import path, reverse

from compressor.exceptions import NonceUnavailableError

try:
    import csp
    import csp.constants
    HAS_DJANGO_CSP = True
    DJANGO_CSP_SELF = csp.constants.SELF
    DJANGO_CSP_NONCE = csp.constants.NONCE
except ImportError:
    HAS_DJANGO_CSP = False
    DJANGO_CSP_SELF = None
    DJANGO_CSP_NONCE = None

IS_DJANGO_6 = DJANGO_VERSION >= (6, 0)
NATIVE_CSP_SELF = None
NATIVE_CSP_NONCE = None
if IS_DJANGO_6:
    import django.utils.csp
    NATIVE_CSP_SELF = django.utils.csp.CSP.SELF
    NATIVE_CSP_NONCE = django.utils.csp.CSP.NONCE


@override_settings(ROOT_URLCONF=__name__)
class CSPTestCaseBase(TestCase):
    view_name = "csp-render-test-template"

    def setUp(self):
        super().setUp()
        self.client = Client()

    def make_request(self, template_name):
        """Retrieve and extract tuple of values extracted from rendered template.

        The templates for this test case are expected to have div elements with
        the two specific identifiers:
         * nonce-value: single string value rendered with the CSP nonce value
                        for the request.
         * compressed: elements capturing including the compressed content.

        Returns a tuple of these two
        """
        response = self.client.post(reverse(self.view_name), data={"template_name": template_name})
        self.assertEqual(response.status_code, 200)
        rendered = parse_html(response.content.decode("utf-8"))
        id_to_el = self._get_ids_to_els(rendered)
        self.assertIn("nonce-value", id_to_el)
        self.assertIn("compressed", id_to_el)
        nonce_value = next(iter(id_to_el["nonce-value"].children), None)
        compressed = "".join(str(el) for el in id_to_el["compressed"].children)
        return (nonce_value, compressed)

    @classmethod
    def _get_ids_to_els(cls, html):
        id_to_el = {}
        for child in html.children:
            if isinstance(child, Element):
                for attr_name, attr_val in child.attributes:
                    if attr_name == "id":
                        assert attr_val not in id_to_el
                        id_to_el[attr_val] = child
                    id_to_el.update(cls._get_ids_to_els(child))
        return id_to_el


def render_test_template(request):
    template = request.POST.get("template_name")
    return TemplateResponse(request, template, {"request": request})


urlpatterns = [
    path("csp-render-test-template", render_test_template, name=CSPTestCaseBase.view_name),
]


TEMPLATES_WITH_CSP_CONTEXT_PROCESSOR = copy.deepcopy(settings.TEMPLATES)
if IS_DJANGO_6:
    for backend in TEMPLATES_WITH_CSP_CONTEXT_PROCESSOR:
        if backend["BACKEND"] == "django.template.backends.django.DjangoTemplates":
            if "OPTIONS" not in backend:
                backend["OPTIONS"] = {}
            if "context_processors" not in backend["OPTIONS"]:
                backend["OPTIONS"]["context_processors"] = []
            backend["OPTIONS"]["context_processors"].append(
                "django.template.context_processors.csp"
            )


@modify_settings(
    MIDDLEWARE={"append": "django.middleware.csp.ContentSecurityPolicyMiddleware"} if IS_DJANGO_6 else {},
)
@override_settings(
    COMPRESS_ENABLED=True,
    SECURE_CSP={
        "script-src": [NATIVE_CSP_SELF, NATIVE_CSP_NONCE],
        "style-src": [NATIVE_CSP_SELF, NATIVE_CSP_NONCE],
    },
    TEMPLATES=TEMPLATES_WITH_CSP_CONTEXT_PROCESSOR,
)
class DjangoNativeCSPTestCase(CSPTestCaseBase):
    """Test native Django 6.0+ CSP nonce support via context.

    Django 6.0+ provides nonces in the template context directly
    via the 'csp_nonce' context variable, using the csp context processor
    combined with the ContentSecurityPolicyMiddleware.
    """

    def setUp(self):
        super().setUp()
        if not IS_DJANGO_6:
            self.skipTest("Django 6.0+ required for native CSP nonce support")

    def test_js_compression_with_native_csp(self):
        nonce_value, compressed = self.make_request("test_csp/native_csp_js.html")
        self.assertHTMLEqual(f'<script src="/static/CACHE/js/output.5ac0dc6ebcf4.js" nonce="{nonce_value}"></script>', compressed)

    def test_css_compression_with_native_csp(self):
        nonce_value, compressed = self.make_request("test_csp/native_csp_css.html")
        self.assertHTMLEqual(f'<link href="/static/CACHE/css/output.fab4811e9952.css" nonce="{nonce_value}" rel="stylesheet" type="text/css">', compressed)


@modify_settings(
    INSTALLED_APPS={"append": "csp"} if HAS_DJANGO_CSP else {},
    MIDDLEWARE={"append": "csp.middleware.CSPMiddleware"} if HAS_DJANGO_CSP else {},
)
@override_settings(
    COMPRESS_ENABLED=True,
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {
            "script-src": [DJANGO_CSP_SELF, DJANGO_CSP_NONCE],
            "style-src": [DJANGO_CSP_SELF, DJANGO_CSP_NONCE],
        }
    },
)
class DjangoCSPTestCase(CSPTestCaseBase):
    """Test django-csp nonce support.

    The django-csp middleware provides nonces via the request.csp_nonce attribute.
    """

    def setUp(self):
        super().setUp()
        if not HAS_DJANGO_CSP:
            self.skipTest("django-csp is not installed")

    def test_js_compression_with_django_csp(self):
        nonce_value, compressed = self.make_request("test_csp/django_csp_js.html")
        self.assertHTMLEqual(f'<script src="/static/CACHE/js/output.5ac0dc6ebcf4.js" nonce="{nonce_value}"></script>', compressed)

    def test_css_compression_with_django_csp(self):
        nonce_value, compressed = self.make_request("test_csp/django_csp_css.html")
        self.assertHTMLEqual(f'<link href="/static/CACHE/css/output.fab4811e9952.css" nonce="{nonce_value}" rel="stylesheet" type="text/css">', compressed)

    @modify_settings(
        MIDDLEWARE={"append": "django.middleware.csp.ContentSecurityPolicyMiddleware"} if IS_DJANGO_6 else {},
    )
    @override_settings(
        SECURE_CSP={
            "script-src": [NATIVE_CSP_SELF, NATIVE_CSP_NONCE],
            "style-src": [NATIVE_CSP_SELF, NATIVE_CSP_NONCE],
        },
        TEMPLATES=TEMPLATES_WITH_CSP_CONTEXT_PROCESSOR,
    )
    def test_django_csp_nonce_takes_precedence_over_native_csp(self):
        if not IS_DJANGO_6:
            self.skipTest("Django 6.0+ and django-csp required")

        self.test_js_compression_with_django_csp()


@override_settings(COMPRESS_ENABLED=True)
class NoCSPSupportTestCase(CSPTestCaseBase):
    """Test behavior when no CSP nonce support is enabled."""

    def test_js_compression_without_django_csp(self):
        with self.assertRaises(NonceUnavailableError):
            self.make_request("test_csp/some_nonce_js.html")

    def test_css_compression_with_django_csp(self):
        with self.assertRaises(NonceUnavailableError):
            self.make_request("test_csp/some_nonce_css.html")

    def test_js_compression_without_any_nonce_still_works(self):
        self.make_request("test_csp/no_nonce_js.html")

    def test_css_compression_without_any_nonce_still_works(self):
        self.make_request("test_csp/no_nonce_css.html")
