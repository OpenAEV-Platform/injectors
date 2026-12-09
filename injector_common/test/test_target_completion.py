from unittest import TestCase
from unittest.mock import MagicMock

from injector_common.outcomes import send_target_outcome_traces
from injector_common.target_completion import TargetCompletion, TargetTrace


class TargetCompletionTest(TestCase):
    def setUp(self):
        self.helper = MagicMock()
        self.results = TargetCompletion(
            self.helper, "inject-1", ["a1", "a2", None], label="nmap scan"
        )
        self.run = {
            "execution_message": "done",
            "execution_status": "SUCCESS",
            "execution_duration": 3,
            "execution_action": "complete",
        }

    def _sent(self):
        return [
            c.kwargs["data"]
            for c in self.helper.api.inject.execution_callback.call_args_list
        ]

    def _trace(self, asset_id, status="EXECUTED"):
        return {
            "execution_message": "host up",
            "execution_status": status,
            "execution_duration": 1,
            "execution_action": "command_execution",
            "execution_context_identifiers": [asset_id],
        }

    def test_first_trace_of_a_sent_asset_is_its_result(self):
        self.results.send_trace(self._trace("a1"))
        self.results.send_trace(self._trace("a1"))
        self.results.send_trace(self._trace("manual"))

        self.assertEqual(
            [d["execution_action"] for d in self._sent()],
            ["complete", "command_execution", "command_execution"],
        )

    def test_finish_gives_the_run_status_to_silent_assets(self):
        self.results.send_trace(self._trace("a1", "WARNING"))
        self.results.complete(self.run)

        sent = self._sent()
        self.assertEqual(sent[1]["execution_action"], "command_execution")
        self.assertEqual(
            [
                (d["execution_context_identifiers"], d["execution_status"])
                for d in sent[2:]
            ],
            [(["a2"], "SUCCESS")],
        )
        self.assertEqual(sent[2]["execution_action"], "complete")

    def test_failed_run_ends_with_the_global_error(self):
        self.results.complete({**self.run, "execution_status": "ERROR"})

        self.assertEqual(self._sent(), [{**self.run, "execution_status": "ERROR"}])

    def test_no_asset_keeps_the_global_complete(self):
        TargetCompletion(self.helper, "inject-1", [], label="nmap scan").complete(
            self.run
        )

        self.assertEqual(self._sent(), [self.run])

    def _send_outcome(self, run_status):
        outcome = MagicMock(scanned=True)
        outcome.resolution.asset_id = "a1"
        outcome.target_trace = TargetTrace("EXECUTED", "host up")
        send_target_outcome_traces(
            self.helper,
            "inject-1",
            [outcome],
            0,
            completion=self.results,
            run_status=run_status,
        )
        return self._sent()[0]["execution_action"]

    def test_outcome_of_a_successful_run_completes_its_asset(self):
        self.assertEqual(self._send_outcome("SUCCESS"), "complete")

    def test_outcome_of_a_failed_run_stays_a_trace(self):
        self.assertEqual(self._send_outcome("ERROR"), "command_execution")

    def test_report_target_finds_the_asset_of_the_target(self):
        results = TargetCompletion.of(
            self.helper,
            "inject-1",
            MagicMock(
                ip_to_asset_id_map={"10.0.0.1": "a1", "manual": None}, skipped=[]
            ),
            label="NetExec",
        )
        trace = TargetTrace("EXECUTED", "10.0.0.1: authenticated")

        results.send_target_trace("10.0.0.1", trace, 2)
        results.send_target_trace("manual", trace, 2)

        self.assertEqual(
            [
                (d["execution_action"], d["execution_context_identifiers"])
                for d in self._sent()
            ],
            [("complete", ["a1"])],
        )
