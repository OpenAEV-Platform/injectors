import unittest

from pyoaev.contracts.contract_config import SupportedLanguage

import nmap.contracts.nmap_contracts as module


class TestNmapContracts(unittest.TestCase):
    def test_nmap_contracts(self):
        prepared_contracts = module.NmapContracts.build_contract()

        self.assertEqual(len(prepared_contracts), 6)

    def test_udp_contracts_are_registered(self):
        prepared_contracts = module.NmapContracts.build_contract()
        by_id = {c["contract_id"]: c for c in prepared_contracts}
        for contract_id in (module.UDP_SCAN_CONTRACT, module.UDP_VERSION_SCAN_CONTRACT):
            with self.subTest(contract_id=contract_id):
                self.assertIn(contract_id, by_id)
                self.assertIn(
                    "UDP", by_id[contract_id]["contract_labels"][SupportedLanguage.en]
                )

    def test_tcp_contracts_keep_their_ids_and_labels(self):
        labels = {
            c["contract_id"]: c["contract_labels"][SupportedLanguage.en]
            for c in module.NmapContracts.build_contract()
        }
        self.assertEqual(labels[module.TCP_SYN_SCAN_CONTRACT], "Nmap - SYN Scan")
        self.assertEqual(
            labels[module.TCP_CONNECT_SCAN_CONTRACT], "Nmap - TCP Connect Scan"
        )
        self.assertEqual(labels[module.FIN_SCAN_CONTRACT], "Nmap - FIN Scan")
