"""Deterministic retrieval over explicitly labelled synthetic support policies."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

DEFAULT_KNOWLEDGE_PATH = Path(__file__).resolve().parents[2] / "data" / "demo_knowledge_base.json"
STOP_WORDS = {
    "about", "after", "again", "also", "and", "are", "because", "been", "before",
    "being", "but", "can", "could", "customer", "does", "for", "from", "have",
    "help", "here", "into", "just", "message", "need", "our", "please", "that",
    "the", "their", "them", "there", "this", "through", "today", "was", "were",
    "what", "when", "where", "with", "would", "you", "your",
}


def _tokens(value: str) -> set[str]:
    return {
        token for token in re.findall(r"[a-z0-9]+", value.lower())
        if len(token) > 2 and token not in STOP_WORDS
    }


def retrieve_policy(
    subject: str,
    message: str,
    knowledge_path: str | Path | None = None,
    threshold: float = 0.20,
) -> dict[str, Any] | None:
    """Return the best policy match, or None when evidence is insufficient.

    Scores are keyword coverage indicators, not probabilities or semantic confidence.
    """
    path = Path(knowledge_path) if knowledge_path else DEFAULT_KNOWLEDGE_PATH
    with path.open("r", encoding="utf-8") as handle:
        policies = json.load(handle)

    query_tokens = _tokens(f"{subject} {message}")
    ranked: list[dict[str, Any]] = []
    for policy in policies:
        keywords = set(policy.get("keywords", []))
        matched = sorted(query_tokens & keywords)
        score = len(matched) / max(len(keywords), 1)
        if matched:
            ranked.append({**policy, "matched_terms": matched, "score": round(score, 3)})

    if not ranked:
        return None
    best = max(ranked, key=lambda item: (item["score"], len(item["matched_terms"])))
    return best if best["score"] >= threshold else None


def build_policy_context(match: dict[str, Any]) -> str:
    """Append traceable policy guidance to a human-editable local draft."""
    return (
        "\n\nPolicy guidance for reviewer consideration:\n"
        f"{match['response_guidance']}\n\n"
        f"Source: {match['policy_id']} — {match['title']} "
        f"(section: {match['section']}). "
        "Demo policy only; verify against current approved company policy before use."
    )
