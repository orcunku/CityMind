import gc

import pytest

from citymind.memory import chroma_lifecycle


class FakeCollection:
    pass


class FakeClient:
    def __init__(self):
        self.close_calls = 0

    def close(self):
        self.close_calls += 1


def test_persistent_session_closes_on_operation_failure(monkeypatch, tmp_path):
    client = FakeClient()
    monkeypatch.setattr(chroma_lifecycle.chromadb, "PersistentClient", lambda **kwargs: client)
    with pytest.raises(RuntimeError, match="operation failed"):
        with chroma_lifecycle.persistent_client(tmp_path) as connection:
            assert connection is client
            raise RuntimeError("operation failed")
    assert client.close_calls == 1


def test_direct_collection_owns_client_until_released(monkeypatch, tmp_path):
    client = FakeClient()
    monkeypatch.setattr(chroma_lifecycle.chromadb, "PersistentClient", lambda **kwargs: client)
    collection = chroma_lifecycle.owned_collection(tmp_path, lambda _: FakeCollection())
    assert client.close_calls == 0
    assert isinstance(collection, FakeCollection)
    del collection
    gc.collect()
    assert client.close_calls == 1


def test_environment_cannot_redirect_embedded_client(monkeypatch, tmp_path):
    monkeypatch.setenv("CHROMA_API_IMPL", "chromadb.api.fastapi.FastAPI")
    captured = {}

    def inspect_client(**kwargs):
        captured.update(kwargs)
        return FakeClient()

    monkeypatch.setattr(chroma_lifecycle.chromadb, "PersistentClient", inspect_client)
    with chroma_lifecycle.persistent_client(tmp_path):
        assert captured["settings"].chroma_api_impl == "chromadb.api.rust.RustBindingsAPI"
