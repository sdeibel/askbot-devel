"""Determine the real client IP address of a request.

Behind a reverse proxy, ``REMOTE_ADDR`` is the proxy's address (often
``127.0.0.1``) and the client's address is in ``X-Forwarded-For``.  That
header is a comma-separated list to which each proxy *appends* the
address it received the request from.  Everything to the left of the
entries added by your own proxies was supplied by the client and can be
forged, so the first entry must never be trusted.

Set ``ASKBOT_TRUSTED_PROXY_COUNT`` in ``settings.py`` to the number of
reverse proxies in front of Django that append to ``X-Forwarded-For``:

* ``0`` (the default): don't trust ``X-Forwarded-For``; use ``REMOTE_ADDR``.
  Right when Django is reached directly, and safe everywhere.
* ``1``: one proxy, such as nginx with
  ``proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`` (or
  ``$remote_addr``).  The last entry is the client's address.
* ``N``: N proxies in a chain; the Nth entry from the right is used.

If the header has fewer entries than expected, or the chosen entry isn't
a valid IP address, ``REMOTE_ADDR`` is used instead.
"""
import ipaddress

from django.conf import settings as django_settings


def _normalize_ip(value):
    """Return ``value`` as a normalized IP address string, or None."""
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def get_trusted_proxy_count():
    """Number of trusted proxies appending to X-Forwarded-For."""
    try:
        count = int(getattr(django_settings, 'ASKBOT_TRUSTED_PROXY_COUNT', 0))
    except (TypeError, ValueError):
        return 0
    return max(count, 0)


def get_client_ip(request):
    """Return the client IP address of ``request`` as a string.

    Uses the ``X-Forwarded-For`` entry added by the outermost trusted
    proxy when ``ASKBOT_TRUSTED_PROXY_COUNT`` is set, else ``REMOTE_ADDR``.
    Returns '' if no valid address is available.
    """
    remote_addr = _normalize_ip(request.META.get('REMOTE_ADDR', '')) or ''

    proxy_count = get_trusted_proxy_count()
    if proxy_count == 0:
        return remote_addr

    forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR', '')
    entries = [entry.strip() for entry in forwarded_for.split(',')]
    entries = [entry for entry in entries if entry]
    if len(entries) < proxy_count:
        return remote_addr

    return _normalize_ip(entries[-proxy_count]) or remote_addr
