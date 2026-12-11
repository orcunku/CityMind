"""
CITYMIND persistent semantic vector memory.

Uses explicit local embeddings and isolates semantic
documents from deterministic numeric incident vectors.
"""

import math
import warnings
from pathlib import Path

import chromadb

from citymind.memory.chroma_lifecycle import owned_collection, persistent_client

from citymind.embeddings.provider import EmbeddingProvider


COLLECTION_NAME = "citymind_semantic"
SCHEMA_VERSION = 1
DISTANCE_METRIC = "cosine"
MAX_SEMANTIC_SEARCH_LIMIT = 20


class SemanticStoreError(Exception):
    """Base exception for semantic memory operations."""


class SemanticCompatibilityError(SemanticStoreError):
    """Raised when collection configuration is incompatible."""


def build_collection_metadata(
    provider: EmbeddingProvider,
) -> dict[str, str | int]:
    """Build versioned semantic collection metadata."""

    model_id = provider.model_id
    dimension = provider.dimension

    if not isinstance(model_id, str) or not model_id.strip():
        raise SemanticCompatibilityError(
            "Invalid embedding model identity"
        )

    if type(dimension) is not int or dimension <= 0:
        raise SemanticCompatibilityError(
            "Invalid embedding dimension"
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "embedding_model_id": model_id,
        "embedding_dimension": dimension,
    }


def validate_collection_compatibility(
    collection,
    provider: EmbeddingProvider,
) -> None:
    """Reject incompatible semantic collections."""

    expected = build_collection_metadata(provider)
    metadata = collection.metadata

    if not isinstance(metadata, dict):
        raise SemanticCompatibilityError(
            "Missing semantic collection metadata"
        )

    for key, value in expected.items():
        actual = metadata.get(key)

        if type(actual) is not type(value) or actual != value:
            raise SemanticCompatibilityError(
                f"Incompatible collection metadata: {key}"
            )

    # ChromaDB 1.5.9 compatibility:
    # Explicit embeddings may use a legacy configuration marker.
    # Preserve strict validation and all unrelated warnings.
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore",
            message=r"^legacy embedding function config$",
            category=DeprecationWarning,
            module=r"^chromadb\.api\.models\.CollectionCommon$",
        )

        configuration = collection.configuration
    hnsw = configuration.get("hnsw")

    if not isinstance(hnsw, dict) or hnsw.get(
        "space"
    ) != DISTANCE_METRIC:
        raise SemanticCompatibilityError(
            "Incompatible collection distance metric"
        )

    if (
        "embedding_function" not in configuration
        or configuration["embedding_function"] is not None
    ):
        raise SemanticCompatibilityError(
            "Unexpected automatic embedding function"
        )


def get_semantic_collection(
    provider: EmbeddingProvider,
    persist_directory: str | Path = "chroma",
):
    """Open or create a compatible semantic collection."""

    try:
        return owned_collection(persist_directory, lambda client: _open_semantic_collection(client, provider))
    except SemanticStoreError:
        raise
    except Exception:
        raise SemanticStoreError("Unable to initialize semantic collection") from None


def _open_semantic_collection(client, provider):
    metadata = build_collection_metadata(provider)
    collection = client.get_or_create_collection(
        name=COLLECTION_NAME,
        configuration={"hnsw": {"space": DISTANCE_METRIC}},
        metadata=metadata,
        embedding_function=None,
    )
    validate_collection_compatibility(collection, provider)
    return collection


def validate_semantic_embedding(
    embedding: list[float],
    dimension: int,
) -> None:
    """Validate semantic vectors before storage or retrieval."""
    if type(dimension) is not int or dimension <= 0:
        raise SemanticCompatibilityError(
            "Invalid embedding dimension"
        )

    if not isinstance(embedding, list) or len(embedding) != dimension:
        raise SemanticCompatibilityError(
            "Unexpected semantic embedding shape"
        )

    if any(
        type(value) is not float or not math.isfinite(value)
        for value in embedding
    ):
        raise SemanticCompatibilityError(
            "Invalid semantic embedding values"
        )

    norm = math.hypot(*embedding)

    if not math.isclose(norm, 1.0, rel_tol=1e-5):
        raise SemanticCompatibilityError(
            "Semantic embedding must be normalized"
        )


def save_semantic_document(
    document_id: str,
    document: str,
    provider: EmbeddingProvider,
    persist_directory: str | Path = "chroma",
    *,
    source_type: str,
    source_id: str,
    source_reference: str,
    city_id: str | None = None,
) -> str:
    """Index a document using explicit local embeddings."""

    if (
        not isinstance(document_id, str)
        or not document_id.strip()
        or len(document_id) > 256
    ):
        raise ValueError("Invalid semantic document ID")

    if not isinstance(document, str) or not document.strip():
        raise ValueError("Invalid semantic document")

    metadata = build_document_metadata(
        source_type, source_id, source_reference
    )
    if city_id is not None:
        from citymind.city_registry import get_city_config

        if source_type != "knowledge":
            raise ValueError("City scope requires curated knowledge")
        metadata["city_id"] = get_city_config(city_id).city_id

    embedding = provider.embed_document(document)

    validate_semantic_embedding(
        embedding, provider.dimension
    )

    try:
        with persistent_client(persist_directory) as client:
            collection = _open_semantic_collection(client, provider)
            collection.upsert(
                ids=[document_id],
                documents=[document],
                embeddings=[embedding],
                metadatas=[metadata],
            )
    except SemanticStoreError:
        raise
    except Exception:
        raise SemanticStoreError(
            "Unable to index semantic document"
        ) from None

    return document_id


def build_document_metadata(
    source_type: str,
    source_id: str,
    source_reference: str,
) -> dict[str, str]:
    """Build provenance metadata for semantic documents."""

    if source_type not in ("incident", "knowledge"):
        raise ValueError("Invalid semantic source type")

    metadata = {
        "source_type": source_type,
        "source_id": source_id,
        "source_reference": source_reference,
    }

    for value in metadata.values():
        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value) > 2048
        ):
            raise ValueError("Invalid semantic source metadata")

    return metadata


def search_semantic_documents(
    query: str,
    provider: EmbeddingProvider,
    persist_directory: str | Path = "chroma",
    limit: int = 5,
    *,
    where: dict | None = None,
    document_ids: list[str] | None = None,
    skip_invalid: bool = False,
) -> list[dict]:
    """Retrieve semantically similar documents."""

    if not isinstance(query, str) or not query.strip():
        raise ValueError("Invalid semantic query")

    if type(limit) is not int or not 1 <= limit <= MAX_SEMANTIC_SEARCH_LIMIT:
        raise ValueError("Invalid semantic search limit")

    try:
        directory = Path(persist_directory)
        if not directory.exists():
            return []
        if not directory.is_dir():
            raise SemanticStoreError("Invalid semantic storage directory")
        if not (directory / "chroma.sqlite3").exists():
            return []
        with persistent_client(directory) as client:
            try:
                collection = client.get_collection(
                    name=COLLECTION_NAME, embedding_function=None,
                )
            except chromadb.errors.NotFoundError:
                return []

            validate_collection_compatibility(collection, provider)
            count = collection.count()
            if count == 0 or document_ids == []:
                return []

            embedding = provider.embed_query(query)
            validate_semantic_embedding(embedding, provider.dimension)

            if document_ids is not None and len(document_ids) <= MAX_SEMANTIC_SEARCH_LIMIT:
                # The approximate index can return no hits for a selective filter
                # immediately after indexing. Rank small eligible subsets exactly.
                results = collection.get(
                    ids=document_ids, where=where, include=["documents", "metadatas", "embeddings"],
                )
                distances = [
                    _cosine_distance(embedding, stored) for stored in results["embeddings"]
                ] if results["ids"] else []
                columns = (results["ids"], results["documents"], results["metadatas"], distances)
                maximum_rows = len(document_ids)
            else:
                results = collection.query(
                    ids=document_ids,
                    where=where,
                    query_embeddings=[embedding],
                    n_results=min(limit, count),
                    include=["documents", "metadatas", "distances"],
                )
                columns = tuple(results[key][0] for key in ("ids", "documents", "metadatas", "distances"))
                maximum_rows = min(limit, count)

            row_count = len(columns[0])
            if row_count > maximum_rows or any(len(column) != row_count for column in columns[1:]):
                raise SemanticStoreError("Invalid semantic response shape")
    except SemanticStoreError:
        raise
    except Exception:
        raise SemanticStoreError(
            "Unable to search semantic documents"
        ) from None

    documents = []
    allowed_ids = set(document_ids) if document_ids is not None else None
    seen_ids = set()
    for vector_id, document, metadata, distance in zip(*columns, strict=True):
        result = {
            "vector_id": vector_id,
            "document": document,
            "metadata": metadata,
            "distance": distance,
        }
        try:
            validate_retrieval_result(result)
            if allowed_ids is not None and vector_id not in allowed_ids:
                raise SemanticStoreError("Retrieved document outside authorized ID scope")
            if vector_id in seen_ids:
                raise SemanticStoreError("Duplicate retrieved document ID")
        except SemanticStoreError:
            if not skip_invalid:
                raise
            continue
        seen_ids.add(vector_id)
        documents.append(result)

    return sorted(documents, key=lambda row: (row["distance"], row["vector_id"]))[:limit]


def _cosine_distance(query: list[float], stored) -> float | None:
    """Return no distance for an invalid stored embedding."""
    try:
        vector = [float(value) for value in stored]
        validate_semantic_embedding(vector, len(query))
    except (TypeError, ValueError, SemanticCompatibilityError):
        return None

    similarity = math.fsum(left * right for left, right in zip(query, vector, strict=True))
    return 1.0 - similarity / (math.hypot(*query) * math.hypot(*vector))


def validate_retrieval_result(result: dict) -> None:
    """Validate retrieved semantic documents."""
    if not isinstance(result, dict):
        raise SemanticStoreError("Invalid retrieval result")

    for key in ("vector_id", "document"):
        value = result.get(key)
        if not isinstance(value, str) or not value.strip():
            raise SemanticStoreError(
                "Invalid retrieved document"
            )

    if len(result["vector_id"]) > 256:
        raise SemanticStoreError("Invalid retrieved document ID")

    metadata = result.get("metadata")

    if not isinstance(metadata, dict):
        raise SemanticStoreError(
            "Missing retrieval metadata"
        )

    try:
        build_document_metadata(
            metadata.get("source_type"),
            metadata.get("source_id"),
            metadata.get("source_reference"),
        )
    except ValueError:
        raise SemanticStoreError(
            "Invalid retrieval metadata"
        ) from None

    if "city_id" in metadata:
        from citymind.city_registry import get_city_config

        try:
            get_city_config(metadata["city_id"])
        except (TypeError, ValueError):
            raise SemanticStoreError("Invalid retrieval city scope") from None

    distance = result.get("distance")

    if (
        type(distance) is not float
        or not math.isfinite(distance)
        or not -1e-6 <= distance <= 2.000001
    ):
        raise SemanticStoreError(
            "Invalid cosine distance"
        )
