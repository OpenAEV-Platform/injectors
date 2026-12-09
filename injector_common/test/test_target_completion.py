from unittest import TestCase
from unittest.mock import MagicMock

from injector_common.outcomes import send_target_outcome_traces
from injector_common.target_completion import TargetCompletion, TargetTrace
from injector_common.targets import TargetExtractionResult, TargetResolution


class TargetCompletionTest(TestCase):
    def setUp(self):
        self.helper = MagicMock()
        self.completion = TargetCompletion(
            self.helper, "inject-1", ["a1", "a2", None], label="nmap scan"
        )
        self.run = {
            "execution_message": "done",
            "execution_status": "SUCCESS",
            "execution_duration": 3,
            "execution_action": "complete",
            "execution_output_structured": "{}",
        }

    def _sent(self):
        return [
            c.kwargs["data"]
            for c in self.helper.api.inject.execution_callback.call_args_list
        ]

    def _actions(self):
        return [
            (
                d["execution_action"],
                (d.get("execution_context_identifiers") or [None])[0],
            )
            for d in self._sent()
        ]

    def test_traces_stay_intermediate(self):
        self.completion.send_asset_trace("a1", TargetTrace("WARNING", "host down"), 1)

        self.assertEqual(self._actions(), [("command_execution", "a1")])

    def test_run_output_goes_before_the_completes(self):
        self.completion.send_asset_trace("a1", TargetTrace("WARNING", "host down"), 1)
        self.completion.complete(self.run)

        self.assertEqual(
            self._actions(),
            [
                ("command_execution", "a1"),
                ("command_execution", None),
                ("complete", "a1"),
                ("complete", "a2"),
            ],
        )
        self.assertEqual(self._sent()[1]["execution_output_structured"], "{}")
        self.assertEqual(
            [d["execution_status"] for d in self._sent()[2:]], ["WARNING", "SUCCESS"]
        )

    def test_asset_keeps_its_worst_status(self):
        self.completion.send_asset_trace("a1", TargetTrace("SUCCESS", "open"), 1)
        self.completion.send_asset_trace("a1", TargetTrace("WARNING", "not scanned"), 1)
        self.completion.send_asset_trace("a1", TargetTrace("SUCCESS", "open"), 1)
        self.completion.complete(self.run)

        self.assertEqual(self._sent()[-2]["execution_status"], "WARNING")

    def test_failed_run_ends_with_the_global_error(self):
        self.completion.complete({**self.run, "execution_status": "ERROR"})

        self.assertEqual(self._sent(), [{**self.run, "execution_status": "ERROR"}])

    def test_no_asset_keeps_the_global_complete(self):
        TargetCompletion(self.helper, "inject-1", [], label="nmap scan").complete(
            self.run
        )

        self.assertEqual(self._sent(), [self.run])

    def test_a_failed_asset_complete_falls_back_to_the_global_complete(self):
        def callback(inject_id, data):
            if data.get("execution_context_identifiers") == ["a1"]:
                raise ValueError("boom")

        self.helper.api.inject.execution_callback.side_effect = callback
        self.completion.complete(self.run)

        self.assertEqual(self._sent()[-1], self.run)

    def test_two_assets_on_one_target_each_complete(self):
        completion = TargetCompletion.of(
            self.helper,
            "inject-1",
            TargetExtractionResult(
                targets=["10.0.0.1"],
                ip_to_asset_id_map={"10.0.0.1": "a2"},
                resolutions=[
                    TargetResolution("10.0.0.1", "a1"),
                    TargetResolution("10.0.0.1", "a2"),
                ],
            ),
            label="NetExec",
        )
        completion.send_target_trace("10.0.0.1", TargetTrace("EXECUTED", "up"), 2)
        completion.send_target_trace("manual", TargetTrace("EXECUTED", "up"), 2)
        completion.complete(self.run)

        self.assertEqual(
            self._actions(),
            [
                ("command_execution", "a1"),
                ("command_execution", "a2"),
                ("command_execution", None),
                ("complete", "a1"),
                ("complete", "a2"),
            ],
        )

    def test_outcome_gives_the_status_of_its_asset(self):
        outcome = MagicMock(scanned=True)
        outcome.resolution.asset_id = "a1"
        outcome.target_trace = TargetTrace("WARNING", "host down")
        send_target_outcome_traces(
            self.helper, "inject-1", [outcome], 0, completion=self.completion
        )
        self.completion.complete(self.run)

        self.assertEqual(self._sent()[2]["execution_status"], "WARNING")
