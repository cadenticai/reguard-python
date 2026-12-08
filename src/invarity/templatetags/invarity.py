"""
``{% load invarity %}{% invarity_script %}``: Invarity's script tag in a Django template, for pages the
middleware doesn't add it to (``"inject": False`` in ``settings.INVARITY``, or compression inside the
app). Add ``"invarity"`` to ``INSTALLED_APPS``.

The tag carries the request's CSP nonce when there is one: Django's own (6.0+,
``ContentSecurityPolicyMiddleware``), django-csp's (``request.csp_nonce``), or the ``csp_nonce`` /
``CSP_NONCE`` their context processors add. ``{% invarity_script nonce=value %}`` passes one yourself.
It renders nothing without a key, or before Django has loaded ``invarity.django.InvarityMiddleware``.
"""
from __future__ import annotations

from typing import Any, List, Optional

from django import template
from django.utils.safestring import SafeString, mark_safe

from invarity.django import script_tag

try:  # Django 6.0+
    from django.middleware.csp import get_nonce as _django_nonce
except ImportError:  # pragma: no cover - older Django
    _django_nonce = None

register = template.Library()


def _request_nonce(context: Any) -> Optional[str]:
    """The request's CSP nonce: from the context processors, else from the request itself."""
    request = getattr(context, "request", None) or context.get("request")
    found: List[Any] = [context.get("csp_nonce"), context.get("CSP_NONCE")]
    if request is not None:
        found.append(getattr(request, "csp_nonce", None))  # django-csp
        if _django_nonce is not None:
            found.append(_django_nonce(request))  # Django's ContentSecurityPolicyMiddleware
    for value in found:
        if value is not None:
            text = str(value)  # a lazy nonce is made here, so the CSP middleware puts it in the header
            if text:
                return text
    return None


@register.simple_tag(takes_context=True)
def invarity_script(context: Any, nonce: Optional[str] = None) -> SafeString:
    """Invarity's script tag, with the request's CSP nonce (or ``nonce``); "" without a key."""
    return mark_safe(script_tag(str(nonce) if nonce is not None else _request_nonce(context)))
