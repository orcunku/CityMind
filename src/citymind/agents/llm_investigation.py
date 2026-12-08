"""Advisory LLM investigation with semantic retrieval."""

from pathlib import Path

from citymind.agents.investigation_prompt import (
    build_investigation_prompt,
)
from citymind.embeddings.provider import EmbeddingProvider
from citymind.llm.provider import LLMProvider
from citymind.llm.output_guard import validate_contextual_output
from citymind.llm.schemas import InvestigationOutput
from citymind.llm.structured import generate_investigation_output
from citymind.rag.query import build_semantic_query
from citymind.rag.retriever import retrieve_rag_context
from citymind.runtime.context import ensure_active


def run_llm_investigation(
    state: dict,
    llm_provider: LLMProvider,
    embedding_provider: EmbeddingProvider,
    persist_directory: str | Path = "chroma",
    db_path: str | Path | None = None,
) -> InvestigationOutput:
    """Generate advisory analysis without action authority."""

    query = build_semantic_query(state)

    ensure_active()
    context = retrieve_rag_context(
        query=query,
        provider=embedding_provider,
        persist_directory=persist_directory,
        db_path=db_path,
    )

    prompt = build_investigation_prompt(state, context)

    ensure_active()
    result = generate_investigation_output(
        provider=llm_provider,
        prompt=prompt,
    )

    validate_contextual_output(
        result,
        is_fresh=state["quality_result"]["is_fresh"],
    )
    return result
