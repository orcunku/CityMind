"""Semantic configuration compatibility and security regression."""

import warnings
from types import SimpleNamespace

import pytest

from citymind.memory.semantic_store import (
    SemanticCompatibilityError,
    build_collection_metadata,
    validate_collection_compatibility,
)


@pytest.fixture
def provider():
    return SimpleNamespace(
        model_id="test-model-v1",
        dimension=384,
    )


@pytest.fixture
def collection(provider):
    return SimpleNamespace(
        metadata=build_collection_metadata(provider),
        _model=SimpleNamespace(serialized_schema=None),
        configuration_json={
            "hnsw": {"space": "cosine"},
            "embedding_function": None,
        },
    )


def test_valid_configuration(collection, provider):
    validate_collection_compatibility(
        collection, provider
    )


@pytest.mark.parametrize(
    "key,value",
    [
        ("embedding_model_id", "wrong-model"),
        ("embedding_dimension", 768),
        ("embedding_dimension", True),
        ("schema_version", True),
        ("schema_version", 999),
    ],
)
def test_incompatible_metadata(
    collection, provider, key, value
):
    collection.metadata[key] = value

    with pytest.raises(SemanticCompatibilityError):
        validate_collection_compatibility(
            collection, provider
        )


def test_incompatible_distance_metric(
    collection, provider
):
    collection.configuration_json["hnsw"]["space"] = "l2"

    with pytest.raises(SemanticCompatibilityError):
        validate_collection_compatibility(
            collection, provider
        )


def test_automatic_embedding_rejected(
    collection, provider
):
    collection.configuration_json[
        "embedding_function"
    ] = object()

    with pytest.raises(SemanticCompatibilityError):
        validate_collection_compatibility(
            collection, provider
        )


def test_missing_embedding_configuration(
    collection, provider
):
    del collection.configuration_json["embedding_function"]

    with pytest.raises(SemanticCompatibilityError):
        validate_collection_compatibility(
            collection, provider
        )


def test_unrelated_warning_not_suppressed(provider):

    class WarningCollection:
        metadata = build_collection_metadata(provider)

        @property
        def configuration_json(self):
            warnings.warn(
                "unrelated compatibility warning",
                DeprecationWarning,
            )

            return {
                "hnsw": {"space": "cosine"},
                "embedding_function": None,
            }

    with warnings.catch_warnings():
        warnings.simplefilter("error")

        with pytest.raises(DeprecationWarning):
            validate_collection_compatibility(
                WarningCollection(), provider
            )


def test_warning_filters_restored(
    collection, provider
):
    with warnings.catch_warnings():
        warnings.simplefilter("error")

        original_filters = warnings.filters.copy()

        validate_collection_compatibility(
            collection, provider
        )

        assert warnings.filters == original_filters
