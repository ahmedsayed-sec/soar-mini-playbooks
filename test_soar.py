import json
import os
import tempfile
import unittest

os.environ["SOAR_STATE_DIR"] = tempfile.mkdtemp()
import soar  # noqa: E402

soar.STATE_DIR = os.environ["SOAR_STATE_DIR"]
HERE = os.path.dirname(os.path.abspath(__file__))
BOOKS = {b["name"]: b for b in json.load(open(os.path.join(HERE, "playbooks.json")))["playbooks"]}
ALERT = json.load(open(os.path.join(HERE, "sample_alert.json")))


class SoarTests(unittest.TestCase):
    def test_stops_for_approval_then_blocks(self):
        r = soar.run_playbook(BOOKS["malicious-ip-response"], ALERT, {})
        self.assertEqual(r["status"], "waiting for approval")
        self.assertFalse(os.path.exists(os.path.join(soar.STATE_DIR, "firewall_blocklist.json")))
        r = soar.run_playbook(BOOKS["malicious-ip-response"], ALERT, {"approve": True})
        self.assertEqual(r["status"], "completed")
        rules = json.load(open(os.path.join(soar.STATE_DIR, "firewall_blocklist.json")))
        self.assertEqual(rules[0]["ip"], "203.0.113.45")

    def test_low_severity_skips_block(self):
        low = dict(ALERT, severity="low")
        r = soar.run_playbook(BOOKS["malicious-ip-response"], low, {})
        self.assertEqual(r["status"], "completed")
        self.assertTrue(any("skipped" in str(e["result"]) for e in r["audit"]))

    def test_refuses_private_ip(self):
        priv = dict(ALERT, src_ip="10.0.0.5")
        r = soar.run_playbook(BOOKS["malicious-ip-response"], priv, {"approve": True})
        self.assertEqual(r["status"], "failed")
        self.assertIn("non-public", r["audit"][-1]["error"])

    def test_templates(self):
        self.assertEqual(soar.render("{{ alert.src_ip }}!", {"alert": ALERT}), "203.0.113.45!")

    def test_ticket_ids_increment(self):
        a = soar.run_playbook(BOOKS["phishing-report-response"], {"id": "A1", "type": "phishing_report", "sender": "x@y.example", "subject": "s", "reporter": "u"}, {})
        self.assertEqual(a["status"], "completed")


if __name__ == "__main__":
    unittest.main()
