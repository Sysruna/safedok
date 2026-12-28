import unittest
from safedok.crypto_shred import ActorKeyRing, scrub_secret_reflection

class CryptoShredTests(unittest.TestCase):
    def test_shred_actor_prevents_reuse(self):
        kr = ActorKeyRing()
        t1 = kr.seal_tag("a1", b"cookie")
        self.assertEqual(len(t1), 64)
        res = kr.shred_actor("a1")
        self.assertTrue(res["shredded"])
        with self.assertRaises(ValueError):
            kr.ensure_dek("a1")
    def test_secret_reflection_scrub(self):
        self.assertEqual(scrub_secret_reflection("echo my-secret-value-99", ["my-secret-value-99", "short"]), "echo [REDACTED_SECRET]")
