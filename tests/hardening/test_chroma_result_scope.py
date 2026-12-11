"""Validate embedded retrieval results before they reach callers."""

from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from citymind.memory import semantic_store


@pytest.mark.parametrize(
    ("ids", "returned_id", "message"),
    [
        (["allowed", "other"], "outside", "outside authorized ID scope"),
        (None, "allowed", "Duplicate retrieved document ID"),
        (["allowed", "other"], "x" * 257, "Invalid retrieved document ID"),
    ],
)
def test_result_scope_and_identity_contract(monkeypatch, tmp_path, ids, returned_id, message):
    (tmp_path / "chroma.sqlite3").touch()
    metadata = {"source_type": "knowledge", "source_id": "source", "source_reference": "fixture:1"}
    exact = {
        "ids": ["allowed", returned_id], "documents": ["a", "b"],
        "metadatas": [metadata, metadata], "embeddings": [[1.0], [1.0]],
    }
    approximate = {key: [exact[key]] for key in ("ids", "documents", "metadatas")}
    approximate["distances"] = [[0.0, 0.0]]
    collection = SimpleNamespace(count=lambda: 2, get=lambda **kwargs: exact,
                                 query=lambda **kwargs: approximate)
    client = SimpleNamespace(get_collection=lambda **kwargs: collection)
    monkeypatch.setattr(semantic_store, "persistent_client", lambda _: nullcontext(client))
    monkeypatch.setattr(semantic_store, "validate_collection_compatibility", lambda *_: None)
    provider = SimpleNamespace(dimension=1, embed_query=lambda _: [1.0])

    with pytest.raises(semantic_store.SemanticStoreError, match=message):
        semantic_store.search_semantic_documents("test", provider, tmp_path, document_ids=ids)
    result = semantic_store.search_semantic_documents(
        "test", provider, tmp_path, document_ids=ids, skip_invalid=True,
    )
    assert [row["vector_id"] for row in result] == ["allowed"]


@pytest.mark.parametrize("ids", [None, ["allowed"]])
def test_mismatched_response_columns_fail_as_store_errors(monkeypatch, tmp_path, ids):
    (tmp_path / "chroma.sqlite3").touch()
    exact = {"ids": ["allowed"], "documents": [], "metadatas": [{}], "embeddings": [[1.0]]}
    approximate = {key: [exact[key]] for key in ("ids", "documents", "metadatas")}
    approximate["distances"] = [[0.0]]
    collection = SimpleNamespace(count=lambda: 1, get=lambda **kwargs: exact,
                                 query=lambda **kwargs: approximate)
    client = SimpleNamespace(get_collection=lambda **kwargs: collection)
    monkeypatch.setattr(semantic_store, "persistent_client", lambda _: nullcontext(client))
    monkeypatch.setattr(semantic_store, "validate_collection_compatibility", lambda *_: None)
    provider = SimpleNamespace(dimension=1, embed_query=lambda _: [1.0])

    with pytest.raises(semantic_store.SemanticStoreError, match="Invalid semantic response shape"):
        semantic_store.search_semantic_documents(
            "test", provider, tmp_path, document_ids=ids, skip_invalid=True,
        )


@pytest.mark.parametrize("ids", [None, ["allowed", "incident"]])
@pytest.mark.parametrize("where", [
    {"source_type": "knowledge"},
    {"source_type": {"$in": ["knowledge"]}},
])
def test_result_source_scope_is_checked_independently_of_ids(monkeypatch, tmp_path, ids, where):
    (tmp_path / "chroma.sqlite3").touch()
    metadata = [
        {"source_type": kind, "source_id": "source", "source_reference": "fixture:1"}
        for kind in ("knowledge", "incident")
    ]
    exact = {"ids": ["allowed", "incident"], "documents": ["a", "b"],
             "metadatas": metadata, "embeddings": [[1.0], [1.0]]}
    approximate = {key: [exact[key]] for key in ("ids", "documents", "metadatas")}
    approximate["distances"] = [[0.0, 0.0]]
    collection = SimpleNamespace(count=lambda: 2, get=lambda **kwargs: exact,
                                 query=lambda **kwargs: approximate)
    client = SimpleNamespace(get_collection=lambda **kwargs: collection)
    monkeypatch.setattr(semantic_store, "persistent_client", lambda _: nullcontext(client))
    monkeypatch.setattr(semantic_store, "validate_collection_compatibility", lambda *_: None)
    provider = SimpleNamespace(dimension=1, embed_query=lambda _: [1.0])

    with pytest.raises(semantic_store.SemanticStoreError, match="outside authorized source scope"):
        semantic_store.search_semantic_documents("test", provider, tmp_path, where=where, document_ids=ids)
    result = semantic_store.search_semantic_documents(
        "test", provider, tmp_path, where=where, document_ids=ids, skip_invalid=True,
    )
    assert [row["vector_id"] for row in result] == ["allowed"]
