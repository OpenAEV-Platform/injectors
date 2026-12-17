from typing import Any, Dict, List, Tuple

from injector_common.data_helpers import DataHelpers


def download_inject_documents(api: Any, data: Dict) -> List[Tuple[str, bytes]]:
    """Download the documents the platform listed for the inject being executed.

    The platform lists them in ``attachments.document_ids`` with the
    authorisation code of the inject; their names come from
    ``injection.inject_documents``.

    Returns:
        ``(document name, file content)`` for each listed document, in order.

    Raises:
        ValueError: when a listed document has no name or no binary content.
        pyoaev.exceptions.OpenAEVError: when the platform refuses the download.
    """
    attachments = data.get("attachments") or {}
    document_ids = attachments.get("document_ids") or []
    if not document_ids:
        return []

    inject_id = DataHelpers.get_inject_id(data)
    authorisation = attachments.get("authorisation_code")
    documents = data.get("injection", {}).get("inject_documents") or []
    names = {doc.get("document_id"): doc.get("document_name") for doc in documents}

    files: List[Tuple[str, bytes]] = []
    for document_id in document_ids:
        name = names.get(document_id)
        if not name:
            raise ValueError(f"Document {document_id} is missing a document_name")
        response = api.inject.resolve_attachment_document(
            inject_id, document_id, authorisation
        )
        content = getattr(response, "content", None)
        if not isinstance(content, bytes):
            raise ValueError(f"Document {name} has no binary content")
        files.append((name, content))
    return files
