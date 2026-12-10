from unittest import TestCase

from pyoaev.signatures.types import ExecutionStatus

from netexec.helpers.netexec_target_traces import target_traces

STDOUT = "\n".join(
    [
        "SMB  10.0.0.5  445  DC01   [*] Windows Server 2019",
        "SMB  10.0.0.5  445  DC01   [+] corp\\admin:Passw0rd (Pwn3d!)",
        "SMB  10.0.0.6  445  WEB01  [-] corp\\admin:Passw0rd STATUS_LOGON_FAILURE",
        "SMB  10.0.0.7  445  FS01   [*] Windows Server 2022",
        "SSH  10.0.0.8  22   10.0.0.8  [-] root:toor Authentication failed.",
        "SMB  10.0.0.10 445  FILESERVER-PROD  [*] Windows Server 2022",
    ]
)


class TargetTracesTest(TestCase):

    def setUp(self):
        self.traces = target_traces(
            STDOUT,
            [
                "10.0.0.5",
                "web01",
                "10.0.0.7",
                "10.0.0.9",
                "dc01.corp.local",
                "10.0.0.8",
                "fileserver-production.corp.local",
            ],
        )

    def test_long_fqdn_target_matches_the_netbios_name(self):
        trace = self.traces["fileserver-production.corp.local"]
        self.assertEqual(trace.status, ExecutionStatus.EXECUTED)

    def test_fqdn_target_matches_the_short_host_name(self):
        trace = self.traces["dc01.corp.local"]
        self.assertEqual(trace.status, ExecutionStatus.EXECUTED)
        self.assertEqual(trace.message, "dc01.corp.local: authenticated")

    def test_credentials_without_domain_are_masked(self):
        self.assertEqual(
            self.traces["10.0.0.8"].message,
            "10.0.0.8: [-] *** Authentication failed.",
        )

    def test_authenticated_target_is_executed(self):
        trace = self.traces["10.0.0.5"]
        self.assertEqual(trace.status, ExecutionStatus.EXECUTED)
        self.assertEqual(trace.message, "10.0.0.5: authenticated")

    def test_error_target_is_warning_with_masked_credentials(self):
        trace = self.traces["web01"]
        self.assertEqual(trace.status, ExecutionStatus.WARNING)
        self.assertEqual(trace.message, "web01: [-] *** STATUS_LOGON_FAILURE")

    def test_reached_target_is_executed(self):
        trace = self.traces["10.0.0.7"]
        self.assertEqual(trace.status, ExecutionStatus.EXECUTED)
        self.assertEqual(trace.message, "10.0.0.7: reached")

    def test_silent_target_is_warning(self):
        trace = self.traces["10.0.0.9"]
        self.assertEqual(trace.status, ExecutionStatus.WARNING)
        self.assertEqual(trace.message, "10.0.0.9: no response")
