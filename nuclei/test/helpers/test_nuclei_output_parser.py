import json
from unittest import TestCase

from nuclei.helpers.nuclei_output_parser import NucleiOutputParser

parser = NucleiOutputParser()


class NucleiOutputParserTest(TestCase):

    def test_parse_single_cve_line(self):
        stdout = json.dumps(
            {
                "matcher-status": True,
                "info": {
                    "classification": {"cve-id": ["CVE-2021-1234"]},
                    "severity": "high",
                },
                "host": "https://example.com",
            }
        )
        result = parser.parse(stdout, {})
        assert result["outputs"]["cve"] == [
            {
                "severity": "high",
                "host": ["https://example.com"],
                "id": "CVE-2021-1234",
                "asset_id": [""],
            }
        ]
        assert "1 CVE" in result["message"]

    def test_parse_multiple_lines_with_duplicates(self):
        stdout = "\n".join(
            [
                json.dumps(
                    {
                        "matcher-status": True,
                        "info": {
                            "classification": {"cve-id": ["CVE-2022-0001"]},
                            "severity": "medium",
                        },
                        "host": "host1",
                    }
                ),
                json.dumps(
                    {
                        "matcher-status": True,
                        "info": {
                            "classification": {"cve-id": ["CVE-2022-0001"]},
                            "severity": "medium",
                        },
                        "host": "host1",
                    }
                ),
            ]
        )
        result = parser.parse(stdout, {"host1": "asset1_id"})
        assert len(result["outputs"]["cve"]) == 1
        assert result["outputs"]["cve"][0]["asset_id"] == ["asset1_id"]

    def test_parse_multiple_lines_with_same_CVES(self):
        stdout = "\n".join(
            [
                json.dumps(
                    {
                        "matcher-status": True,
                        "info": {
                            "classification": {"cve-id": ["CVE-2022-0001"]},
                            "severity": "medium",
                        },
                        "host": "host1",
                    }
                ),
                json.dumps(
                    {
                        "matcher-status": True,
                        "info": {
                            "classification": {"cve-id": ["CVE-2022-0001"]},
                            "severity": "medium",
                        },
                        "host": "host2",
                    }
                ),
            ]
        )
        result = parser.parse(stdout, {"host1": "asset1_id", "host2": "asset2_id"})
        assert len(result["outputs"]["cve"]) == 1
        assert result["outputs"]["cve"][0]["asset_id"] == ["asset1_id", "asset2_id"]

    def test_parse_with_text_output(self):
        stdout = "Some plain text vuln result\nAnother result line"
        result = parser.parse(stdout, {})
        assert result["outputs"]["cve"] == []
        assert result["outputs"]["others"] == [
            "Some plain text vuln result",
            "Another result line",
        ]
        assert "2 Vulnerabilities" in result["message"]

    # ----------------------------------------------------------------
    # action_output: raw stdout, additive alongside cve/others (which keep
    # behaving exactly as they do today), independent of whether any line
    # parsed as a CVE match.
    # ----------------------------------------------------------------

    def test_action_output_present_alongside_others(self):
        stdout = "Some plain text vuln result\nAnother result line"
        result = parser.parse(stdout, {})
        self.assertEqual(result["outputs"]["action_output"], stdout)
        # "others" is untouched by the addition.
        self.assertEqual(
            result["outputs"]["others"],
            ["Some plain text vuln result", "Another result line"],
        )

    def test_action_output_present_alongside_cve(self):
        stdout = json.dumps(
            {
                "matcher-status": True,
                "info": {
                    "classification": {"cve-id": ["CVE-2021-1234"]},
                    "severity": "high",
                },
                "host": "https://example.com",
            }
        )
        result = parser.parse(stdout, {})
        self.assertEqual(result["outputs"]["action_output"], stdout)
        self.assertEqual(len(result["outputs"]["cve"]), 1)

    def test_action_output_absent_for_blank_stdout(self):
        result = parser.parse("   \n  ", {})
        self.assertNotIn("action_output", result["outputs"])

    # ----------------------------------------------------------------
    # Matches without a CVE id (#642): Nuclei's JSONL writes the keys of an
    # exposure, misconfiguration or technology template with null values.
    # ----------------------------------------------------------------

    @staticmethod
    def _match(info, **extra):
        line = {
            "matcher-status": True,
            "template-id": "kubelet-api-exposed",
            "host": "10.0.0.5",
            "matched-at": "10.0.0.5:10250",
            "info": info,
        }
        line.update(extra)
        return json.dumps(line)

    def test_cve_id_null_goes_to_others(self):
        stdout = self._match({"severity": "medium", "classification": {"cve-id": None}})
        result = parser.parse(stdout, {})
        self.assertEqual(result["outputs"]["cve"], [])
        self.assertEqual(
            result["outputs"]["others"],
            ["kubelet-api-exposed [medium] 10.0.0.5:10250"],
        )
        self.assertIn("1 Vulnerabilities", result["message"])

    def test_classification_null_goes_to_others(self):
        stdout = self._match({"severity": "info", "classification": None})
        result = parser.parse(stdout, {})
        self.assertEqual(result["outputs"]["cve"], [])
        self.assertEqual(len(result["outputs"]["others"]), 1)

    def test_info_and_severity_null(self):
        result = parser.parse(self._match(None), {})
        self.assertEqual(result["outputs"]["cve"], [])
        self.assertEqual(
            result["outputs"]["others"],
            ["kubelet-api-exposed [Unknown Severity] 10.0.0.5:10250"],
        )
        result = parser.parse(self._match({"severity": None, "classification": {}}), {})
        self.assertIn("[Unknown Severity]", result["outputs"]["others"][0])

    def test_cve_id_key_absent_goes_to_others(self):
        result = parser.parse(
            self._match({"severity": "low", "classification": {"cwe-id": ["cwe-200"]}}),
            {},
        )
        self.assertEqual(result["outputs"]["cve"], [])
        self.assertEqual(len(result["outputs"]["others"]), 1)

    def test_cve_id_string(self):
        stdout = self._match(
            {"severity": "high", "classification": {"cve-id": "cve-2021-44228"}}
        )
        result = parser.parse(stdout, {"10.0.0.5": "asset-1"})
        self.assertEqual(
            result["outputs"]["cve"],
            [
                {
                    "id": "CVE-2021-44228",
                    "asset_id": ["asset-1"],
                    "host": ["10.0.0.5"],
                    "severity": "high",
                }
            ],
        )
        self.assertEqual(result["outputs"]["others"], [])

    def test_cve_id_list_with_several_ids(self):
        stdout = self._match(
            {
                "severity": "critical",
                "classification": {"cve-id": ["cve-2023-0001", None, "CVE-2023-0002"]},
            }
        )
        result = parser.parse(stdout, {})
        self.assertEqual(
            sorted(f["id"] for f in result["outputs"]["cve"]),
            ["CVE-2023-0001", "CVE-2023-0002"],
        )

    def test_mixed_scan_keeps_every_finding(self):
        stdout = "\n".join(
            [
                self._match(
                    {
                        "severity": "high",
                        "classification": {"cve-id": ["CVE-2021-1234"]},
                    },
                    **{"template-id": "CVE-2021-1234"},
                ),
                self._match({"severity": "medium", "classification": {"cve-id": None}}),
                self._match(
                    {"severity": "info", "classification": None},
                    **{"template-id": "openssh-detect", "matched-at": "10.0.0.5:22"},
                ),
                # The same non-CVE match twice is reported once.
                self._match({"severity": "medium", "classification": {"cve-id": None}}),
            ]
        )
        result = parser.parse(stdout, {})
        self.assertEqual([f["id"] for f in result["outputs"]["cve"]], ["CVE-2021-1234"])
        self.assertEqual(
            result["outputs"]["others"],
            [
                "kubelet-api-exposed [medium] 10.0.0.5:10250",
                "openssh-detect [info] 10.0.0.5:22",
            ],
        )
        self.assertEqual(result["outputs"]["action_output"], stdout)
        self.assertIn("1 CVE", result["message"])
        self.assertIn("2 Vulnerabilities", result["message"])

    def test_unreadable_match_is_skipped_and_others_kept(self):
        stdout = "\n".join(
            [
                # A JSON value that is not an object is kept as text.
                "[1, 2]",
                # A match whose info is of an unexpected type is skipped.
                json.dumps(
                    {
                        "matcher-status": True,
                        "info": {"classification": {"cve-id": ["CVE-2020-0001"]}},
                        "host": {"not": "hashable"},
                    }
                ),
                self._match(
                    {
                        "severity": "high",
                        "classification": {"cve-id": ["CVE-2021-1234"]},
                    }
                ),
            ]
        )
        result = parser.parse(stdout, {})
        self.assertEqual([f["id"] for f in result["outputs"]["cve"]], ["CVE-2021-1234"])
        self.assertEqual(result["outputs"]["others"], ["[1, 2]"])

    def test_unmatched_line_is_ignored(self):
        stdout = json.dumps(
            {"matcher-status": False, "info": {"classification": {"cve-id": None}}}
        )
        result = parser.parse(stdout, {})
        self.assertEqual(result["outputs"]["cve"], [])
        self.assertEqual(result["outputs"]["others"], [])
