import unittest
from lab import experiment


class Handshakes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runs = experiment()

    def test_groups(self):
        self.assertIn("X25519MLKEM768", self.runs["X25519MLKEM768"])
        self.assertIn("X25519", self.runs["X25519"])
        self.assertNotIn("MLKEM", self.runs["X25519"])

    def test_identity(self):
        for text in self.runs.values():
            self.assertIn("Verification: OK", text)
            self.assertIn("ecdsa", text.lower())
            self.assertNotIn("PRIVATE KEY", text)
