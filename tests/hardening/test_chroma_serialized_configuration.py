"""Check the embedded raw configuration guard against the real collection shape."""
from types import SimpleNamespace

import pytest

from citymind.memory import semantic_store, vector_store


@pytest.mark.parametrize("fault", [None, "configuration", "dense-schema", "sparse-schema"])
def test_serialized_embedding_guard_uses_no_deserializing_accessors(monkeypatch, tmp_path, fault):
    provider = SimpleNamespace(model_id="fixture", dimension=1)
    collection = semantic_store.get_semantic_collection(provider, tmp_path)

    def unexpected_access(_):
        pytest.fail("Embedding configuration was deserialized before validation")

    for name in ("configuration", "schema"):
        monkeypatch.setattr(type(collection), name, property(unexpected_access))

    active = {"type": "known", "name": "local-inert-fixture", "config": {}}
    if fault == "configuration":
        collection.configuration_json["embedding_function"] = active
    elif fault:
        schema = collection._model.serialized_schema
        if fault == "dense-schema":
            schema["keys"]["#embedding"]["float_list"]["vector_index"]["config"]["embedding_function"] = active
        else:
            schema["defaults"]["sparse_vector"]["sparse_vector_index"]["config"]["embedding_function"] = active

    if fault:
        with pytest.raises(semantic_store.SemanticCompatibilityError, match="automatic embedding"):
            semantic_store.validate_collection_compatibility(collection, provider)
    else:
        semantic_store.validate_collection_compatibility(collection, provider)


def test_numeric_write_rejects_unsafe_schema_before_upsert(monkeypatch, tmp_path):
    collection = vector_store.get_incident_collection(tmp_path)
    schema = collection._model.serialized_schema
    schema["keys"]["#embedding"]["float_list"]["vector_index"]["config"]["embedding_function"] = {
        "type": "known", "name": "local-inert-fixture", "config": {},
    }
    monkeypatch.setattr(type(collection), "upsert", lambda *args, **kwargs: pytest.fail("Unsafe upsert was reached"))
    monkeypatch.setattr(type(collection._client), "get_or_create_collection",
                        lambda *args, **kwargs: collection._model)
    with pytest.raises(ValueError, match="automatic embedding"):
        vector_store.save_incident_vector(1, 25.0, "fresh", "normal", "review", tmp_path)


@pytest.mark.parametrize("target", ["configuration", "schema"])
def test_nested_embedding_cannot_hide_in_array(target):
    from citymind.memory.chroma_lifecycle import explicit_embedding_configuration

    config = {"hnsw": {"space": "l2"}, "embedding_function": None}
    schema = {}
    root = schema if target == "schema" else config
    root["future"] = [{"embedding_function": {"type": "known", "name": "inert"}}]
    collection = SimpleNamespace(configuration_json=config, _model=SimpleNamespace(serialized_schema=schema))
    with pytest.raises(ValueError, match="automatic embedding"):
        explicit_embedding_configuration(collection, "l2")


@pytest.mark.parametrize("fault", ["cyclic", "wide"])
def test_embedding_guard_has_finite_traversal(fault):
    from citymind.memory.chroma_lifecycle import explicit_embedding_configuration

    config = {"hnsw": {"space": "l2"}, "embedding_function": None}
    schema = {}
    schema["extra"] = schema if fault == "cyclic" else [0] * 4097
    collection = SimpleNamespace(configuration_json=config, _model=SimpleNamespace(serialized_schema=schema))
    with pytest.raises(ValueError, match="Oversized"):
        explicit_embedding_configuration(collection, "l2")
