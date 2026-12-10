import unittest

import tls_pqc.helpers.tls_probe as module
from cryptography.hazmat.primitives.asymmetric import ec
from tests.certs import chain, ec_key, rsa_key
from tls_pqc.helpers.openssl_runner import (
    HandshakeResult,
    is_connection_failure,
    s_client_args,
)

# s_client 3.5 output of a TLS 1.3 session that negotiated the hybrid group.
TLS13_HYBRID = """CONNECTED(00000003)
---
{chain}---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Negotiated TLS1.3 group: X25519MLKEM768
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_256_GCM_SHA384
"""

# s_client output of a TLS 1.2 session on a classical curve.
TLS12_CLASSICAL = """CONNECTED(00000003)
---
{chain}---
Server Temp Key: X25519, 253 bits
---
New, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256
SSL-Session:
    Protocol  : TLSv1.2
    Cipher    : ECDHE-RSA-AES128-GCM-SHA256
"""

FAILED = """CONNECTED(00000003)
---
New, (NONE), Cipher is (NONE)
"""


def ok(stdout):
    return HandshakeResult(returncode=0, stdout=stdout, stderr="")


def failed(stderr="tlsv1 alert protocol version"):
    return HandshakeResult(returncode=1, stdout=FAILED, stderr="error:" + stderr)


TIMED_OUT = HandshakeResult(returncode=-1, stdout="", stderr="", timed_out=True)


def no_sleep(_delay):
    pass


class FakeRunner:
    """Answers the main handshake (-showcerts) and each pinned version."""

    def __init__(self, main, versions):
        self.main = main
        self.versions = versions
        self.calls = []

    def __call__(self, args, timeout):
        self.calls.append(args)
        if "-showcerts" in args:
            return self.main
        for version, flags in module.TLS_VERSIONS.items():
            if flags[0] in args:
                return ok(FAILED) if version not in self.versions else self.main
        raise AssertionError(args)


class TestParseHandshake(unittest.TestCase):
    def test_tls13_hybrid(self):
        session = module.parse_handshake(TLS13_HYBRID.format(chain=""))
        self.assertEqual(
            session,
            {
                "version": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "group": "X25519MLKEM768",
            },
        )

    def test_tls12_temp_key(self):
        session = module.parse_handshake(TLS12_CLASSICAL.format(chain=""))
        self.assertEqual(session["version"], "TLSv1.2")
        self.assertEqual(session["cipher"], "ECDHE-RSA-AES128-GCM-SHA256")
        self.assertEqual(session["group"], "X25519")

    def test_tls13_classical_peer_temp_key(self):
        stdout = (
            "Peer Temp Key: X25519, 253 bits\n"
            "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
        )
        session = module.parse_handshake(stdout)
        self.assertEqual(session["version"], "TLSv1.3")
        self.assertEqual(session["group"], "X25519")

    def test_failed_handshake_has_no_cipher(self):
        self.assertIsNone(module.parse_handshake(FAILED)["cipher"])
        self.assertFalse(module.handshake_succeeded(failed()))

    def test_timeout_is_a_failure(self):
        result = HandshakeResult(-1, TLS13_HYBRID, "", timed_out=True)
        self.assertFalse(module.handshake_succeeded(result))


class TestProbeEndpoint(unittest.TestCase):
    def test_ready_endpoint(self):
        leaf, ca = chain(ec_key(ec.SECP384R1), ec_key(ec.SECP384R1))
        runner = FakeRunner(
            ok(TLS13_HYBRID.format(chain=leaf + ca)), {"TLSv1.2", "TLSv1.3"}
        )

        report = module.probe_endpoint(
            "example.test", 443, server_name="example.test", runner=runner
        )

        self.assertTrue(report.reachable)
        self.assertTrue(report.hybrid_pqc)
        self.assertEqual(report.negotiated_group, "X25519MLKEM768")
        self.assertEqual(report.accepted_versions, ["TLSv1.2", "TLSv1.3"])
        self.assertEqual(len(report.certificates), 2)
        self.assertTrue(report.pqc_ready)
        self.assertEqual(
            report.findings(),
            [
                "example.test:443: post-quantum ready (X25519MLKEM768 negotiated, "
                "TLSv1.3 only, chain passes)"
            ],
        )
        # The main handshake offers the hybrid group first and asks for the chain.
        main_args = runner.calls[0]
        self.assertIn("-showcerts", main_args)
        groups = main_args[main_args.index("-groups") + 1]
        self.assertTrue(groups.startswith("X25519MLKEM768:"))
        self.assertIn("-servername", main_args)
        # One pinned handshake per version follows.
        self.assertEqual(len(runner.calls), 1 + len(module.TLS_VERSIONS))

    def test_classical_endpoint_with_legacy_versions_and_p256_ca(self):
        leaf, ca = chain(rsa_key(2048), ec_key(ec.SECP256R1))
        runner = FakeRunner(
            ok(TLS12_CLASSICAL.format(chain=leaf + ca)),
            {"TLSv1.0", "TLSv1.1", "TLSv1.2"},
        )

        report = module.probe_endpoint("192.0.2.10", 8443, runner=runner)

        self.assertTrue(report.reachable)
        self.assertFalse(report.hybrid_pqc)
        self.assertFalse(report.pqc_ready)
        findings = report.findings()
        self.assertEqual(
            findings,
            [
                "192.0.2.10:8443: hybrid post-quantum key exchange X25519MLKEM768 "
                "not negotiated (group X25519): traffic is exposed to harvest now, "
                "decrypt later",
                "192.0.2.10:8443: legacy protocol TLSv1.0 accepted",
                "192.0.2.10:8443: legacy protocol TLSv1.1 accepted",
                "192.0.2.10:8443: TLS 1.3 not supported",
                "192.0.2.10:8443: CA certificate 'Test CA' uses an ECDSA P-256 "
                "key, distrusted by Chrome from 15 March 2027",
                "192.0.2.10:8443: certificate 'example.test' key RSA 2048 bits is "
                "below the RSA 3072 transition floor",
                "192.0.2.10:8443: certificate 'Test CA' key EC 256 bits is below "
                "the P-384 transition floor",
            ],
        )
        # An IP target is probed without SNI.
        self.assertIn("-noservername", runner.calls[0])
        # Legacy versions are offered at security level 0.
        tls10 = [c for c in runner.calls if "-tls1" in c][0]
        self.assertIn("DEFAULT:@SECLEVEL=0", tls10)

    def test_unreachable_endpoint(self):
        runner = FakeRunner(failed("connect:errno=111"), set())
        delays = []

        report = module.probe_endpoint(
            "10.0.0.1", 443, runner=runner, sleep=delays.append
        )

        self.assertFalse(report.reachable)
        self.assertFalse(report.pqc_ready)
        self.assertEqual(
            report.findings(),
            ["10.0.0.1:443: TLS handshake failed (error:connect:errno=111)"],
        )
        # The refused connection is retried, then no version is checked.
        self.assertEqual(len(runner.calls), module.CONNECTION_ATTEMPTS)
        self.assertEqual(delays, [1.0, 3.0])

    def test_connection_failures_are_retried(self):
        leaf, ca = chain(ec_key(ec.SECP384R1), ec_key(ec.SECP384R1))
        ready = ok(TLS13_HYBRID.format(chain=leaf + ca))
        refused = failed("BIO_connect:Connection refused")
        answers = {"-showcerts": [refused, ready], "-tls1_3": [refused, ready]}

        def answer(args, timeout):
            for flag, queue in answers.items():
                if flag in args:
                    return queue.pop(0) if len(queue) > 1 else queue[0]
            return ready if "-tls1_2" in args else ok(FAILED)

        report = module.probe_endpoint(
            "busy.test", 443, server_name="busy.test", runner=answer, sleep=no_sleep
        )

        self.assertTrue(report.pqc_ready)
        self.assertEqual(report.accepted_versions, ["TLSv1.2", "TLSv1.3"])

    def test_a_newer_version_dropped_reads_as_not_accepted(self):
        # The main handshake offered TLS 1.3 and the server chose TLS 1.2: a TLS
        # 1.3 handshake that times out does not leave the version in doubt.
        main = ok(TLS12_CLASSICAL.format(chain=""))

        def answer(args, timeout):
            if "-tls1_3" in args:
                return TIMED_OUT
            return main if "-tls1_2" in args or "-showcerts" in args else ok(FAILED)

        report = module.probe_endpoint(
            "busy.test", 443, server_name="busy.test", runner=answer, sleep=no_sleep
        )

        self.assertTrue(report.reachable)
        self.assertEqual(report.accepted_versions, ["TLSv1.2"])

    def test_legacy_versions_dropped_by_a_firewall_read_as_not_accepted(self):
        # TLS 1.0 and 1.1 hellos are silently dropped, TLS 1.2 then answers: the
        # drop is aimed at the legacy versions, not at the host.
        leaf, ca = chain(ec_key(ec.SECP384R1), ec_key(ec.SECP384R1))
        ready = ok(TLS13_HYBRID.format(chain=leaf + ca))
        calls = []

        def answer(args, timeout):
            calls.append(args)
            if "-tls1" in args or "-tls1_1" in args:
                return TIMED_OUT
            return ready

        report = module.probe_endpoint(
            "fw.test", 443, server_name="fw.test", runner=answer, sleep=no_sleep
        )

        self.assertTrue(report.reachable)
        self.assertEqual(report.accepted_versions, ["TLSv1.2", "TLSv1.3"])
        self.assertTrue(report.pqc_ready)
        self.assertEqual(report.exposures(), [])
        # Each drop was tried again before it counted.
        self.assertEqual(sum("-tls1" in a for a in calls), module.CONNECTION_ATTEMPTS)

    def test_drops_with_no_later_answer_are_not_assessed(self):
        # The main handshake answers, then every handshake times out: a rate limit
        # on the host says nothing about TLS 1.0, so no verdict.
        main = ok(TLS13_HYBRID.format(chain=""))

        def answer(args, timeout):
            return main if "-showcerts" in args else TIMED_OUT

        report = module.probe_endpoint(
            "busy.test", 443, server_name="busy.test", runner=answer, sleep=no_sleep
        )

        self.assertFalse(report.reachable)
        self.assertEqual(report.exposures(), [])
        self.assertEqual(
            report.findings(),
            ["busy.test:443: TLS handshake failed (TLSv1.0 not checked: timed out)"],
        )

    def test_a_drop_without_a_main_answer_is_not_assessed(self):
        # The main handshake failed: a timed-out version proves nothing.
        def answer(args, timeout):
            if "-tls1_2" in args:
                return ok(TLS12_CLASSICAL.format(chain=""))
            if "-showcerts" in args:
                return ok(FAILED)
            return TIMED_OUT

        report = module.probe_endpoint(
            "old.test", 443, server_name="old.test", runner=answer, sleep=no_sleep
        )

        self.assertFalse(report.reachable)

    def test_reset_on_a_pinned_version_reads_as_not_accepted(self):
        # A TLS 1.2 server that closes the connection when asked for TLS 1.3.
        main = ok(TLS12_CLASSICAL.format(chain=""))
        calls = []

        def answer(args, timeout):
            calls.append(args)
            if "-tls1_3" in args:
                return failed("read:errno=104")
            return main if "-tls1_2" in args or "-showcerts" in args else ok(FAILED)

        report = module.probe_endpoint(
            "old.test", 443, server_name="old.test", runner=answer, sleep=no_sleep
        )

        self.assertTrue(report.reachable)
        self.assertEqual(report.accepted_versions, ["TLSv1.2"])
        self.assertEqual(sum("-tls1_3" in args for args in calls), 1)

    def test_a_negotiated_version_stays_accepted_after_a_reset(self):
        leaf, ca = chain(ec_key(ec.SECP384R1), ec_key(ec.SECP384R1))
        ready = ok(TLS13_HYBRID.format(chain=leaf + ca))

        def answer(args, timeout):
            if "-tls1_3" in args:
                return failed("read:errno=104")
            return ready if "-tls1_2" in args or "-showcerts" in args else ok(FAILED)

        report = module.probe_endpoint(
            "busy.test", 443, server_name="busy.test", runner=answer, sleep=no_sleep
        )

        self.assertTrue(report.pqc_ready)
        self.assertEqual(report.accepted_versions, ["TLSv1.2", "TLSv1.3"])

    def test_no_retry_past_the_deadline(self):
        calls = []

        def answer(args, timeout):
            calls.append(args)
            return failed("BIO_connect:Connection refused")

        report = module.probe_endpoint(
            "down.test",
            443,
            server_name="down.test",
            runner=answer,
            sleep=no_sleep,
            deadline=100.5,
            clock=lambda: 100.0,
        )

        self.assertFalse(report.reachable)
        self.assertEqual(len(calls), 1)

    def test_an_eof_before_any_answer_is_a_failed_connection(self):
        leaf, ca = chain(ec_key(ec.SECP384R1), ec_key(ec.SECP384R1))
        ready = ok(TLS13_HYBRID.format(chain=leaf + ca))
        eof = failed("unexpected eof while reading")
        main = [eof, ready]

        def answer(args, timeout):
            if "-showcerts" in args:
                return main.pop(0)
            return ready if "-tls1_2" in args or "-tls1_3" in args else eof

        report = module.probe_endpoint(
            "busy.test", 443, server_name="busy.test", runner=answer, sleep=no_sleep
        )

        # The main handshake is tried again; an EOF on a pinned version is the
        # server's answer, as a reset is: not accepted.
        self.assertTrue(report.pqc_ready)
        self.assertEqual(report.accepted_versions, ["TLSv1.2", "TLSv1.3"])

    def test_a_handshake_that_got_a_cipher_is_not_run_again(self):
        leaf, ca = chain(ec_key(ec.SECP384R1), ec_key(ec.SECP384R1))
        shutdown_reset = HandshakeResult(
            returncode=1,
            stdout=TLS13_HYBRID.format(chain=leaf + ca),
            stderr="read:errno=104",
        )
        calls = []

        def answer(args, timeout):
            calls.append(args)
            if "-showcerts" in args or "-tls1_2" in args or "-tls1_3" in args:
                return shutdown_reset
            return ok(FAILED)

        report = module.probe_endpoint(
            "ready.test", 443, server_name="ready.test", runner=answer, sleep=no_sleep
        )

        self.assertTrue(report.pqc_ready)
        self.assertEqual(sum("-showcerts" in args for args in calls), 1)

    def test_no_handshake_starts_past_the_deadline(self):
        now = [100.0]
        main = ok(TLS12_CLASSICAL.format(chain=""))
        calls = []

        def answer(args, timeout):
            calls.append(args)
            now[0] = 200.0  # the main handshake used up the scan budget
            return main

        report = module.probe_endpoint(
            "slow.test",
            443,
            server_name="slow.test",
            runner=answer,
            sleep=no_sleep,
            deadline=150.0,
            clock=lambda: now[0],
        )

        self.assertFalse(report.reachable)
        self.assertEqual(len(calls), 1)
        self.assertEqual(report.error, "TLSv1.0 not checked: scan time limit reached")

    def test_legacy_only_endpoint_is_reachable(self):
        # The main handshake (1.2 or 1.3) fails, TLS 1.0 still answers.
        legacy = ok(TLS12_CLASSICAL.format(chain=""))

        def answer(args, timeout):
            if "-tls1" in args:
                return legacy
            return failed()

        report = module.probe_endpoint("old.test", 443, runner=answer)

        self.assertTrue(report.reachable)
        self.assertEqual(report.accepted_versions, ["TLSv1.0"])
        self.assertIn(
            "old.test:443: legacy protocol TLSv1.0 accepted", report.findings()
        )

    def test_to_dict(self):
        leaf, ca = chain(ec_key(ec.SECP384R1), ec_key(ec.SECP384R1))
        runner = FakeRunner(ok(TLS13_HYBRID.format(chain=leaf + ca)), {"TLSv1.3"})
        data = module.probe_endpoint("h.test", 443, runner=runner).to_dict()
        self.assertEqual(data["endpoint"], "h.test:443")
        self.assertTrue(data["pqc_ready"])
        self.assertEqual(len(data["certificates"]), 2)


class TestSClientArgs(unittest.TestCase):
    def test_ipv6_address_is_bracketed(self):
        args = s_client_args("2001:db8::1", 443, None, [])
        self.assertEqual(
            args[:4], ["openssl", "s_client", "-connect", "[2001:db8::1]:443"]
        )


class TestIsConnectionFailure(unittest.TestCase):
    def test_refused_reset_and_timed_out_connections(self):
        for stderr in (
            "error:8000006F:system library:BIO_connect:Connection refused",
            "connect:errno=111",
            "read:errno=104",
        ):
            self.assertTrue(is_connection_failure(failed(stderr)), stderr)
        self.assertTrue(
            is_connection_failure(
                HandshakeResult(returncode=-1, stdout="", stderr="", timed_out=True)
            )
        )

    def test_a_refused_version_is_a_tls_answer(self):
        self.assertFalse(is_connection_failure(failed("tlsv1 alert protocol version")))
