from __future__ import annotations

import unittest
from unittest.mock import patch

import requests

from camera_audit import local_network, outside


def response(status, body):
    value = requests.Response()
    value.status_code = status
    value._content = body
    return value


class OutsideTests(unittest.TestCase):
    def run_display(self, answer, replies):
        with patch.object(local_network, "detect"), patch("builtins.input", return_value=answer), \
             patch.object(outside.requests, "get", side_effect=replies) as get, patch("builtins.print") as output:
            outside.display()
        return get, "\n".join(str(call.args[0]) for call in output.call_args_list)

    def test_nothing_is_sent_without_approval(self):
        get, text = self.run_display("", [])
        get.assert_not_called()
        self.assertIn("Nothing was sent", text)

    def test_record_is_shown_for_own_public_address(self):
        record = b'{"ip":"8.8.8.8","ports":[554,53],"vulns":[],"hostnames":["a\\u001b[2J"],"tags":[]}'
        get, text = self.run_display("y", [response(200, b"8.8.8.8"), response(200, record)])
        self.assertEqual(get.call_args.args[0], "https://internetdb.shodan.io/8.8.8.8")
        self.assertIn("53, 554", text)
        self.assertIn("Worth checking (web, camera or telnet ports): 554", text)
        self.assertNotIn("\x1b", text)

    def test_missing_record_is_not_reported_as_safe(self):
        _, text = self.run_display("y", [response(200, b"8.8.8.8"), response(404, b"{}")])
        self.assertIn("does not prove", text)

    def test_private_address_is_never_looked_up(self):
        with self.assertRaises(ValueError):
            self.run_display("y", [response(200, b"192.168.1.5")])


if __name__ == "__main__":
    unittest.main()
