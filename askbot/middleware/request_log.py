"""Request logging middleware for DDoS monitoring and analysis."""
import logging
import time

from askbot.conf import settings as askbot_settings
from askbot.utils.client_ip import get_client_ip


logger = logging.getLogger('askbot.request_log')

STATIC_PREFIXES = ('/m/', '/upfiles/')


class RequestLogMiddleware:

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if not askbot_settings.REQUEST_LOG_ENABLED:
            return self.get_response(request)

        path = request.path

        # Optionally skip static file paths
        if askbot_settings.REQUEST_LOG_IGNORE_STATIC:
            if any(path.startswith(p) for p in STATIC_PREFIXES):
                return self.get_response(request)

        start = time.monotonic()
        response = self.get_response(request)
        duration = time.monotonic() - start

        # Client IP, from X-Forwarded-For only as far as the configured
        # trusted proxies vouch for it (see askbot.utils.client_ip)
        ip = get_client_ip(request)
        method = request.method
        status = response.status_code
        user = request.user.username if hasattr(request, 'user') and request.user.is_authenticated else 'anonymous'
        ratelimited = getattr(request, '_ratelimited', False)

        parts = [
            'ip=%s' % ip,
            'method=%s' % method,
            # path and user are client-controlled: %r quotes and escapes
            # them, so they can't forge fields such as ratelimited=true
            # or inject newlines into the log that fail2ban reads
            'path=%r' % path,
            'status=%s' % status,
            'time=%.3fs' % duration,
            'user=%r' % user,
        ]
        if ratelimited:
            parts.append('ratelimited=true')

        logger.info(' '.join(parts))

        return response
