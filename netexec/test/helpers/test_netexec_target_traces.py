from unittest import TestCase

from pyoaev.signatures.types import ExecutionStatus

from netexec.helpers.netexec_target_traces import target_traces

STDOUT = "\n".join(
    [
        "SMB  10.0.0.5  445  DC01   [*] Windows Server 2019",
        "SMB  10.0.0.5  445  DC01   [+] corp\\admin:Passw0rd (Pwn3d!)",
        "SMB  10.0.0.6  445  WEB01  [-] corp\\admin:Passw0rd STATUS_LOGON_FAILURE",
        "SMB  10.0.0.7  445  FS01   [*] Windows Server 2022",
    ]
)


class TargetTracesTest(TestCase):

    def setUp(self):
        self.traces = target_traces(
            STDOUT, ["10.0.0.5", "web01", "10.0.0.7", "10.0.0.9"]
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
