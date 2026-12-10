import unittest

from netexec.openaev_netexec import _redact_cmd


class RedactCmdTest(unittest.TestCase):
    def test_credentials_are_masked_in_the_traced_command(self):
        cmd = ["nxc", "smb", "10.0.0.1", "-u", "admin", "-p", "secret", "-d", "corp"]
        self.assertEqual(
            _redact_cmd(cmd),
            ["nxc", "smb", "10.0.0.1", "-u", "***", "-p", "***", "-d", "***"],
        )

    def test_command_without_credentials_is_unchanged(self):
        cmd = ["nxc", "smb", "10.0.0.1", "--shares"]
        self.assertEqual(_redact_cmd(cmd), cmd)


if __name__ == "__main__":
    unittest.main()
