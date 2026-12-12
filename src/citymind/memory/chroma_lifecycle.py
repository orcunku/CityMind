"""Own the lifetime of embedded Chroma clients used by CityMind."""

from contextlib import contextmanager
from pathlib import Path
from threading import RLock
import weakref

import chromadb


# Chroma creates and tears down per-path systems around a shared refcount.
# Serialize those transitions while allowing independent operations to run.
_client_lock = RLock()


def explicit_embedding_configuration(collection, distance):
    """Check Chroma 1.5.9's serialized fields before Python deserializes them."""
    configuration = collection.configuration_json
    if not isinstance(configuration, dict):
        raise ValueError("Invalid serialized collection configuration")
    hnsw = configuration.get("hnsw")
    if not isinstance(hnsw, dict) or hnsw.get("space") != distance:
        raise ValueError("Incompatible collection distance metric")

    if ("embedding_function" not in configuration
            or configuration["embedding_function"] not in (None, {"type": "legacy"})):
        raise ValueError("Unexpected automatic embedding function")

    # Chroma reads this model field through Collection.schema on writes.
    schema = collection._model.serialized_schema
    if schema is not None and not isinstance(schema, dict):
        raise ValueError("Invalid serialized collection schema")
    # Future fields and list elements must not bypass the raw-field check.
    # Bound traversal even for an aliased or cyclic in-memory model.
    pending = [((), schema), ((), configuration)]
    remaining = 4096
    while pending:
        path, node = pending.pop()
        if not isinstance(node, (dict, list)):
            continue
        remaining -= len(node)
        if remaining < 0 or len(path) > 32:
            raise ValueError("Oversized serialized collection settings")
        entries = node.items() if isinstance(node, dict) else enumerate(node)
        for key, value in entries:
            if key != "embedding_function":
                if isinstance(value, (dict, list)):
                    pending.append(((*path, key), value))
                continue
            if node is configuration:
                continue  # Validated separately above, including the null sentinel.
            inactive = value == {"type": "legacy"} or (
                path[-2:] == ("sparse_vector_index", "config")
                and value == {"type": "unknown"}
            )
            if not inactive:
                raise ValueError("Unexpected automatic embedding function in collection settings")


def _open_client(path):
    with _client_lock:
        return chromadb.PersistentClient(
            path=str(Path(path).resolve()),
            settings=chromadb.config.Settings(
                chroma_api_impl="chromadb.api.rust.RustBindingsAPI",
                anonymized_telemetry=False,
                allow_reset=False,
            ),
        )


def _close_client(client):
    with _client_lock:
        client.close()


@contextmanager
def persistent_client(path):
    client = _open_client(path)
    try:
        yield client
    finally:
        _close_client(client)


def owned_collection(path, open_collection):
    """Keep the existing return-a-collection API and attach its client's lifetime."""
    client = _open_client(path)
    try:
        collection = open_collection(client)
        weakref.finalize(collection, _close_client, client)
        return collection
    except BaseException:
        _close_client(client)
        raise
