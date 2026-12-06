import datetime
import unittest

import tls_pqc.helpers.certificate_analyzer as module
from cryptography.hazmat.primitives.asymmetric import ec
from tests.certs import chain, ec_key, rsa_key


class TestCertificateAnalyzer(unittest.TestCase):
    def test_split_pem_chain_keeps_order(self):
        leaf, ca = chain(rsa_key(), rsa_key())
        text = "CONNECTED\n" + leaf + "noise\n" + ca + "---\n"
        self.assertEqual(module.split_pem_chain(text), [leaf.strip(), ca.strip()])

    def test_ca_on_p256_is_flagged(self):
        leaf, ca = chain(ec_key(ec.SECP384R1), ec_key(ec.SECP256R1))
        infos = module.analyze_chain(module.split_pem_chain(leaf + ca))

        self.assertEqual([i.subject for i in infos], ["example.test", "Test CA"])
        leaf_info, ca_info = infos
        self.assertFalse(leaf_info.is_ca)
        self.assertFalse(leaf_info.ca_on_p256)
        self.assertEqual(leaf_info.curve, "secp384r1")
        self.assertTrue(ca_info.is_ca)
        self.assertTrue(ca_info.ca_on_p256)
        self.assertEqual(ca_info.public_key_algorithm, "EC")
        self.assertEqual(ca_info.public_key_size, 256)
        self.assertEqual(ca_info.signature_algorithm, "ecdsa-with-SHA256")
        # P-256 is also under the P-384 transition floor.
        self.assertTrue(ca_info.below_transition_size)

    def test_leaf_on_p256_is_not_a_ca_flag(self):
        leaf, ca = chain(ec_key(ec.SECP256R1), ec_key(ec.SECP384R1))
        leaf_info, ca_info = module.analyze_chain(module.split_pem_chain(leaf + ca))
        self.assertFalse(leaf_info.ca_on_p256)
        self.assertFalse(ca_info.ca_on_p256)

    def test_rsa_sizes_against_the_transition_floor(self):
        leaf, ca = chain(rsa_key(2048), rsa_key(3072))
        leaf_info, ca_info = module.analyze_chain(module.split_pem_chain(leaf + ca))
        self.assertEqual(leaf_info.public_key_algorithm, "RSA")
        self.assertEqual(leaf_info.public_key_size, 2048)
        self.assertTrue(leaf_info.below_transition_size)
        self.assertEqual(ca_info.public_key_size, 3072)
        self.assertFalse(ca_info.below_transition_size)
        self.assertEqual(ca_info.signature_algorithm, "sha256WithRSAEncryption")

    def test_rsa_2048_is_sound_today(self):
        leaf, _ = chain(rsa_key(2048), rsa_key(2048))
        now = datetime.datetime(2026, 6, 1, tzinfo=datetime.timezone.utc)
        info = module.analyze_chain(module.split_pem_chain(leaf), now=now)[0]
        self.assertFalse(info.weak_key)
        self.assertFalse(info.weak_signature)
        self.assertFalse(info.expired)
        self.assertEqual(info.weaknesses(), [])

    def test_expired_certificate_is_weak(self):
        leaf, _ = chain(rsa_key(2048), rsa_key(2048))
        later = datetime.datetime(2036, 6, 1, tzinfo=datetime.timezone.utc)
        info = module.analyze_chain(module.split_pem_chain(leaf), now=later)[0]
        self.assertTrue(info.expired)
        self.assertEqual(info.weaknesses(), ["expired on 2035-12-30T00:00:00Z"])

    def test_weak_signature_names(self):
        self.assertTrue(module._weak_signature("sha1WithRSAEncryption"))
        self.assertTrue(module._weak_signature("ecdsa-with-SHA1"))
        self.assertTrue(module._weak_signature("md5WithRSAEncryption"))
        self.assertFalse(module._weak_signature("sha256WithRSAEncryption"))
        self.assertFalse(module._weak_signature("ecdsa-with-SHA256"))

    def test_weak_key_sizes(self):
        self.assertTrue(module._weak_key("RSA", 1024))
        self.assertFalse(module._weak_key("RSA", 2048))
        self.assertTrue(module._weak_key("EC", 224))
        self.assertFalse(module._weak_key("EC", 256))

    def test_unparsable_block_is_skipped(self):
        leaf, _ = chain(rsa_key(), rsa_key())
        broken = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
        infos = module.analyze_chain([broken, leaf])
        self.assertEqual(len(infos), 1)
        self.assertEqual(infos[0].position, 1)

    def test_to_dict_is_json_ready(self):
        leaf, ca = chain(rsa_key(), rsa_key())
        data = module.analyze_chain(module.split_pem_chain(leaf))[0].to_dict()
        self.assertEqual(data["not_after"], "2035-12-30T00:00:00Z")
        self.assertFalse(data["expired"])
        self.assertFalse(data["post_quantum"])
