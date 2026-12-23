import unittest
import threading
import time
import requests
import subprocess
import os
import sys
import ctypes

# Add parent directory to path so we can import the app
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from webhook_listener import app, API_KEY, is_valid_ip

class WebhookTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Start the Flask app in a separate background thread
        cls.server_thread = threading.Thread(target=app.run, kwargs={'host': '127.0.0.1', 'port': 5001, 'use_reloader': False})
        cls.server_thread.daemon = True
        cls.server_thread.start()
        # Give the server a moment to start
        time.sleep(2)

    @unittest.skipIf(sys.platform != "win32" or not ctypes.windll.shell32.IsUserAnAdmin(), "Requires Windows with Administrator privileges to modify Windows Firewall")
    def test_valid_ip_blocks_firewall(self):
        """Test that sending a valid IP results in a Windows Firewall rule being added."""
        test_ip = '192.168.100.100'
        # Must match the rule name created by webhook_listener.py (Block_SIEM_<ip>);
        # the previous expectation used a pre-refactor name and failed on Windows CI.
        rule_name = f"Block_SIEM_{test_ip}"
        
        try:
            # Send the payload to the webhook with auth
            headers = {'x-api-key': API_KEY}
            response = requests.post('http://127.0.0.1:5001/webhook', json={'ip': test_ip}, headers=headers)
            self.assertEqual(response.status_code, 200)
            self.assertIn("blocked via Windows Firewall", response.json().get('message', ''))
            
            # Verify the rule was actually added by querying the Windows Firewall
            result = subprocess.run(
                ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"], 
                capture_output=True, text=True
            )
            self.assertIn(rule_name, result.stdout)
            
        finally:
            # Cleanup: delete the rule so we don't clutter the system
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"], 
                capture_output=True, text=True
            )

    def test_invalid_ip_format(self):
        """Test that sending an invalid IP format is rejected."""
        headers = {'x-api-key': API_KEY}
        response = requests.post('http://127.0.0.1:5001/webhook', json={'ip': 'not_an_ip'}, headers=headers)
        self.assertEqual(response.status_code, 400)
        self.assertIn("Invalid IP format", response.json().get('error', ''))

    def test_non_string_ip_rejected(self):
        """A JSON number/bool/null 'ip' is a 400, not a 500.

        ipaddress.ip_address() parses ints and bools as addresses, so
        without a type check they passed validation and crashed the
        firewall/ledger code downstream.
        """
        self.assertTrue(is_valid_ip('1.1.1.1'))
        self.assertTrue(is_valid_ip('::1'))
        for bad in (2130706433, True, None, ['1.1.1.1'], {'ip': '1.1.1.1'}):
            self.assertFalse(is_valid_ip(bad), repr(bad))
        headers = {'x-api-key': API_KEY}
        for bad in (2130706433, True, None):
            response = requests.post('http://127.0.0.1:5001/webhook',
                                     json={'ip': bad}, headers=headers)
            self.assertEqual(response.status_code, 400, repr(bad))
            self.assertIn("Invalid IP format",
                          response.json().get('error', ''))

    def test_non_object_payload_rejected(self):
        """A non-object JSON body, malformed JSON, or a non-JSON body is
        a JSON 400, not a 500/HTML error page.

        A list/string containing "ip" used to pass the `'ip' in data`
        membership check and then crash on data['ip']; request.json
        raised Flask's HTML 400/415 for malformed or non-JSON bodies.
        """
        headers = {'x-api-key': API_KEY}
        for bad in (["ip"], "ip", 123, True):
            response = requests.post('http://127.0.0.1:5001/webhook',
                                     json=bad, headers=headers)
            self.assertEqual(response.status_code, 400, repr(bad))
            self.assertIn("Invalid payload",
                          response.json().get('error', ''))
        for body, content_type in (("{not json", "application/json"),
                                   ("ip=1.1.1.1", "text/plain"),
                                   ("", "application/json")):
            response = requests.post(
                'http://127.0.0.1:5001/webhook', data=body,
                headers={**headers, 'Content-Type': content_type})
            self.assertEqual(response.status_code, 400, repr(body))
            self.assertIn("Invalid payload",
                          response.json().get('error', ''))

    def test_missing_ip_field(self):
        """Test that missing the IP field entirely is rejected."""
        headers = {'x-api-key': API_KEY}
        response = requests.post('http://127.0.0.1:5001/webhook', json={'something_else': '123'}, headers=headers)
        self.assertEqual(response.status_code, 400)
        self.assertIn("Invalid payload", response.json().get('error', ''))
        
    def test_unauthorized_access(self):
        """Test that missing or invalid API keys result in 401 Unauthorized."""
        # No headers
        response1 = requests.post('http://127.0.0.1:5001/webhook', json={'ip': '1.1.1.1'})
        self.assertEqual(response1.status_code, 401)
        
        # Bad API key
        headers = {'x-api-key': 'fake_key'}
        response2 = requests.post('http://127.0.0.1:5001/webhook', json={'ip': '1.1.1.1'}, headers=headers)
        self.assertEqual(response2.status_code, 401)

if __name__ == '__main__':
    unittest.main()
