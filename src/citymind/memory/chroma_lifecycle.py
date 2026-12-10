"""Own the lifetime of embedded Chroma clients used by CityMind."""

from contextlib import contextmanager
from pathlib import Path
from threading import RLock
import weakref

import chromadb


# Chroma creates and tears down per-path systems around a shared refcount.
# Serialize those transitions while allowing independent operations to run.
_client_lock = RLock()


def _open_client(path):
    with _client_lock:
        return chromadb.PersistentClient(path=str(Path(path).resolve()))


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
