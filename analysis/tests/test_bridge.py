from __future__ import annotations

import unittest

from analysis.bridge import PROMPT_SUFFIXES, ListenerConfig, is_authorized


class _Headers(dict):
    pass


class _Request:
    def __init__(self, headers):
        self.headers = _Headers(headers)


class _WS:
    def __init__(self, headers=None):
        if headers is not None:
            self.request = _Request(headers)


class BridgeTests(unittest.TestCase):
    def test_auth_disabled_when_no_token(self):
        self.assertTrue(is_authorized(_WS(), None))
        self.assertTrue(is_authorized(_WS({}), ""))

    def test_auth_requires_matching_bearer_token(self):
        ws = _WS({"Authorization": "Bearer s3cret"})
        self.assertTrue(is_authorized(ws, "s3cret"))
        self.assertFalse(is_authorized(ws, "wrong"))
        self.assertFalse(is_authorized(_WS({}), "s3cret"))

    def test_auth_accepts_lowercase_header(self):
        ws = _WS({"authorization": "Bearer abc"})
        self.assertTrue(is_authorized(ws, "abc"))

    def test_auth_rejects_missing_request_object(self):
        self.assertFalse(is_authorized(object(), "abc"))

    def test_config_defaults_are_conservative(self):
        config = ListenerConfig(host="127.0.0.1", port=443)
        self.assertTrue(config.telemetry)
        self.assertIsNone(config.token)

    def test_prompt_suffixes_cover_unix_and_windows(self):
        self.assertIn(b"$ ", PROMPT_SUFFIXES)
        self.assertIn(b"# ", PROMPT_SUFFIXES)
        self.assertIn(b"> ", PROMPT_SUFFIXES)


if __name__ == "__main__":
    unittest.main()
