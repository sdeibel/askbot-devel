"""Tests for request logging middleware."""
from unittest.mock import patch

from django.test import TestCase, RequestFactory, override_settings

from askbot.tests.utils import with_settings
from askbot.middleware.request_log import RequestLogMiddleware


class RequestLogMiddlewareTests(TestCase):
    """Tests for the request logging middleware."""

    def setUp(self):
        self.factory = RequestFactory()

    def _make_middleware(self, status_code=200):
        response = type('Response', (), {'status_code': status_code})()
        return RequestLogMiddleware(lambda request: response)

    @with_settings(REQUEST_LOG_ENABLED=True, REQUEST_LOG_IGNORE_STATIC=True)
    def test_logs_request(self):
        middleware = self._make_middleware()
        request = self.factory.get('/questions/')
        request.META['REMOTE_ADDR'] = '1.2.3.4'
        request.user = type('User', (), {
            'is_authenticated': False,
            'username': 'anonymous'
        })()

        with patch('askbot.middleware.request_log.logger') as mock_logger:
            middleware(request)
            mock_logger.info.assert_called_once()
            log_msg = mock_logger.info.call_args[0][0]
            self.assertIn('ip=1.2.3.4', log_msg)
            self.assertIn('method=GET', log_msg)
            self.assertIn("path='/questions/'", log_msg)
            self.assertIn('status=200', log_msg)
            self.assertIn("user='anonymous'", log_msg)
            self.assertNotIn('ratelimited', log_msg)

    @with_settings(REQUEST_LOG_ENABLED=True, REQUEST_LOG_IGNORE_STATIC=True)
    def test_logs_ratelimited_flag(self):
        middleware = self._make_middleware(status_code=429)
        request = self.factory.get('/questions/')
        request.META['REMOTE_ADDR'] = '1.2.3.4'
        request._ratelimited = True
        request.user = type('User', (), {
            'is_authenticated': False,
            'username': 'anonymous'
        })()

        with patch('askbot.middleware.request_log.logger') as mock_logger:
            middleware(request)
            log_msg = mock_logger.info.call_args[0][0]
            self.assertIn('ratelimited=true', log_msg)

    @with_settings(REQUEST_LOG_ENABLED=True, REQUEST_LOG_IGNORE_STATIC=True)
    def test_skips_static_paths(self):
        middleware = self._make_middleware()
        request = self.factory.get('/m/default/media/js/utils.js')
        request.META['REMOTE_ADDR'] = '1.2.3.4'

        with patch('askbot.middleware.request_log.logger') as mock_logger:
            middleware(request)
            mock_logger.info.assert_not_called()

    @with_settings(REQUEST_LOG_ENABLED=True, REQUEST_LOG_IGNORE_STATIC=False)
    def test_logs_static_when_not_ignored(self):
        middleware = self._make_middleware()
        request = self.factory.get('/m/default/media/js/utils.js')
        request.META['REMOTE_ADDR'] = '1.2.3.4'
        request.user = type('User', (), {
            'is_authenticated': False,
            'username': 'anonymous'
        })()

        with patch('askbot.middleware.request_log.logger') as mock_logger:
            middleware(request)
            mock_logger.info.assert_called_once()

    def _log_message(self, path='/questions/', remote_addr='127.0.0.1',
                     forwarded_for=None, user=None, ratelimited=False):
        middleware = self._make_middleware()
        request = self.factory.get(path)
        request.META['REMOTE_ADDR'] = remote_addr
        if forwarded_for is not None:
            request.META['HTTP_X_FORWARDED_FOR'] = forwarded_for
        request.user = user or type('User', (), {
            'is_authenticated': False,
            'username': 'anonymous'
        })()
        if ratelimited:
            request._ratelimited = True
        with patch('askbot.middleware.request_log.logger') as mock_logger:
            middleware(request)
            return mock_logger.info.call_args[0][0]

    @with_settings(REQUEST_LOG_ENABLED=True, REQUEST_LOG_IGNORE_STATIC=True)
    @override_settings(ASKBOT_TRUSTED_PROXY_COUNT=1)
    def test_x_forwarded_for_logged(self):
        """Behind one trusted proxy, the log uses the X-Forwarded-For IP."""
        log_msg = self._log_message(forwarded_for='203.0.113.50')
        self.assertIn('ip=203.0.113.50', log_msg)
        self.assertNotIn('ip=127.0.0.1', log_msg)

    @with_settings(REQUEST_LOG_ENABLED=True, REQUEST_LOG_IGNORE_STATIC=True)
    @override_settings(ASKBOT_TRUSTED_PROXY_COUNT=1)
    def test_forged_x_forwarded_for_not_logged(self):
        """A client-supplied leading X-Forwarded-For entry isn't logged."""
        log_msg = self._log_message(forwarded_for='192.0.2.99, 203.0.113.50')
        self.assertTrue(log_msg.startswith('ip=203.0.113.50 '), log_msg)
        self.assertNotIn('192.0.2.99', log_msg)

    @with_settings(REQUEST_LOG_ENABLED=True, REQUEST_LOG_IGNORE_STATIC=True)
    def test_x_forwarded_for_ignored_without_trusted_proxy(self):
        log_msg = self._log_message(remote_addr='1.2.3.4',
                                    forwarded_for='192.0.2.99')
        self.assertTrue(log_msg.startswith('ip=1.2.3.4 '), log_msg)

    @with_settings(REQUEST_LOG_ENABLED=True, REQUEST_LOG_IGNORE_STATIC=True)
    def test_path_cannot_forge_fields(self):
        """A crafted path can't end the line with ratelimited=true or
        start a new line (what fail2ban and monitor.sh look for)."""
        log_msg = self._log_message(
            path='/x%0A[2026-01-01 00:00:00,000] ip=192.0.2.99 ratelimited=true')
        self.assertNotIn('\n', log_msg)
        self.assertFalse(log_msg.endswith('ratelimited=true'), log_msg)
        self.assertIn("path='/x\\n[", log_msg)

        log_msg = self._log_message(path='/x%20ratelimited=true')
        self.assertIn("path='/x ratelimited=true'", log_msg)
        self.assertFalse(log_msg.endswith('ratelimited=true'), log_msg)

    @with_settings(REQUEST_LOG_ENABLED=True, REQUEST_LOG_IGNORE_STATIC=True)
    def test_user_cannot_forge_fields(self):
        user = type('User', (), {
            'is_authenticated': True,
            'username': 'x ratelimited=true'
        })()
        log_msg = self._log_message(user=user)
        self.assertTrue(log_msg.endswith("user='x ratelimited=true'"), log_msg)

    @with_settings(REQUEST_LOG_ENABLED=True, REQUEST_LOG_IGNORE_STATIC=True)
    def test_ratelimited_flag_is_last_field(self):
        log_msg = self._log_message(ratelimited=True)
        self.assertTrue(log_msg.endswith(" user='anonymous' ratelimited=true"),
                        log_msg)

    @with_settings(REQUEST_LOG_ENABLED=False)
    def test_disabled_skips_logging(self):
        middleware = self._make_middleware()
        request = self.factory.get('/questions/')
        request.META['REMOTE_ADDR'] = '1.2.3.4'

        with patch('askbot.middleware.request_log.logger') as mock_logger:
            middleware(request)
            mock_logger.info.assert_not_called()
