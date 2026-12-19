"""Regression tests for the webhook API-key bootstrap.

The generated key must be persisted to .env but never written to the log:
logs are shared for debugging and easily committed by accident.
"""
import os
import sys
import tempfile
import unittest

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from webhook_listener import ensure_api_key


class EnsureApiKeyTest(unittest.TestCase):
    def test_existing_key_returned_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_path = os.path.join(tmp, ".env")
            key = ensure_api_key(env={"WEBHOOK_API_KEY": "already-set"}, env_path=env_path)
            self.assertEqual(key, "already-set")
            self.assertFalse(os.path.exists(env_path))

    def test_generated_key_persisted_but_never_logged(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_path = os.path.join(tmp, ".env")
            with self.assertLogs(level="INFO") as logs:
                key = ensure_api_key(env={}, env_path=env_path)
            self.assertTrue(key)
            with open(env_path) as f:
                self.assertIn(f"WEBHOOK_API_KEY={key}", f.read())
            for line in logs.output:
                self.assertNotIn(key, line)

    def test_append_after_missing_trailing_newline(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_path = os.path.join(tmp, ".env")
            with open(env_path, "w") as f:
                f.write("OTHER=value")  # no trailing newline
            key = ensure_api_key(env={}, env_path=env_path)
            with open(env_path) as f:
                lines = f.read().splitlines()
            self.assertEqual(lines[0], "OTHER=value")
            self.assertEqual(lines[1], f"WEBHOOK_API_KEY={key}")


if __name__ == "__main__":
    unittest.main()
