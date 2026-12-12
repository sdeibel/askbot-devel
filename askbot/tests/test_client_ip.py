"""Tests for askbot.utils.client_ip (client IP behind reverse proxies)."""
from django.test import TestCase, RequestFactory, override_settings

from askbot.utils.client_ip import get_client_ip


class ClientIpTests(TestCase):
    """Tests for askbot.utils.client_ip.get_client_ip."""

    def setUp(self):
        self.factory = RequestFactory()

    def _ip(self, remote_addr='127.0.0.1', forwarded_for=None):
        request = self.factory.get('/')
        request.META['REMOTE_ADDR'] = remote_addr
        if forwarded_for is not None:
            request.META['HTTP_X_FORWARDED_FOR'] = forwarded_for
        return get_client_ip(request)

    def test_default_ignores_forwarded_for(self):
        self.assertEqual(self._ip('1.2.3.4', '5.6.7.8'), '1.2.3.4')

    @override_settings(ASKBOT_TRUSTED_PROXY_COUNT=1)
    def test_one_proxy_uses_last_entry(self):
        self.assertEqual(self._ip(forwarded_for='9.9.9.9, 5.6.7.8'), '5.6.7.8')
        self.assertEqual(self._ip(forwarded_for=' 5.6.7.8 '), '5.6.7.8')

    @override_settings(ASKBOT_TRUSTED_PROXY_COUNT=2)
    def test_two_proxies_use_second_from_right(self):
        self.assertEqual(self._ip(forwarded_for='9.9.9.9, 5.6.7.8, 10.0.0.2'),
                         '5.6.7.8')

    @override_settings(ASKBOT_TRUSTED_PROXY_COUNT=2)
    def test_too_few_entries_falls_back(self):
        self.assertEqual(self._ip('1.2.3.4', '5.6.7.8'), '1.2.3.4')

    @override_settings(ASKBOT_TRUSTED_PROXY_COUNT=1)
    def test_invalid_entry_falls_back(self):
        self.assertEqual(self._ip('1.2.3.4', 'evil'), '1.2.3.4')
        self.assertEqual(self._ip('1.2.3.4', ''), '1.2.3.4')
        self.assertEqual(self._ip('1.2.3.4', ', ,'), '1.2.3.4')

    @override_settings(ASKBOT_TRUSTED_PROXY_COUNT=1)
    def test_ipv6_normalized(self):
        self.assertEqual(self._ip(forwarded_for='2001:DB8:0::1'), '2001:db8::1')

    def test_invalid_remote_addr_gives_empty(self):
        self.assertEqual(self._ip('garbage'), '')

    @override_settings(ASKBOT_TRUSTED_PROXY_COUNT='bogus')
    def test_bad_setting_treated_as_zero(self):
        self.assertEqual(self._ip('1.2.3.4', '5.6.7.8'), '1.2.3.4')
