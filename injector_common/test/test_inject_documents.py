import unittest
from unittest.mock import MagicMock

from injector_common.inject_documents import download_inject_documents

AUTHORISATION = "authorisation-code"


def _data(document_ids, documents):
    return {
        "injection": {"inject_id": "inject-1", "inject_documents": documents},
        "attachments": {
            "document_ids": document_ids,
            "authorisation_code": AUTHORISATION,
        },
    }


class TestDownloadInjectDocuments(unittest.TestCase):
    def setUp(self):
        self.api = MagicMock()
        self.resolve = self.api.inject.resolve_attachment_document
        self.resolve.return_value = MagicMock(content=b"file")

    def test_downloads_listed_documents_with_their_names(self):
        documents = [
            {"document_id": "doc-1", "document_name": "a.txt"},
            {"document_id": "doc-2", "document_name": "b.txt"},
        ]

        files = download_inject_documents(self.api, _data(["doc-1"], documents))

        self.assertEqual(files, [("a.txt", b"file")])
        self.resolve.assert_called_once_with("inject-1", "doc-1", AUTHORISATION)

    def test_nothing_to_download(self):
        for data in (
            {"injection": {"inject_id": "inject-1"}},
            {"injection": {"inject_id": "inject-1"}, "attachments": None},
            _data([], []),
            _data(None, []),
        ):
            with self.subTest(data=data):
                self.assertEqual(download_inject_documents(self.api, data), [])
        self.resolve.assert_not_called()

    def test_listed_document_without_name_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "doc-1 is missing a document_name"):
            download_inject_documents(self.api, _data(["doc-1"], []))
        self.resolve.assert_not_called()

    def test_response_without_binary_content_is_rejected(self):
        self.resolve.return_value = {"message": "not a file"}
        documents = [{"document_id": "doc-1", "document_name": "a.txt"}]

        with self.assertRaisesRegex(ValueError, "a.txt has no binary content"):
            download_inject_documents(self.api, _data(["doc-1"], documents))

    def test_platform_refusal_is_raised(self):
        self.resolve.side_effect = RuntimeError("403")
        documents = [{"document_id": "doc-1", "document_name": "a.txt"}]

        with self.assertRaises(RuntimeError):
            download_inject_documents(self.api, _data(["doc-1"], documents))


if __name__ == "__main__":
    unittest.main()
