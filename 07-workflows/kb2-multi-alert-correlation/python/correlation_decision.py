def main(persisted):
    matches = persisted.get("matches") or []
    reviews = persisted.get("reviews") or []
    candidates = persisted.get("candidates") or []
    return {"status": persisted.get("correlation_status", "not_evaluated"),
            "correlated": bool(matches), "matches": matches, "reviews": reviews,
            "candidates": candidates, "ledger_status": persisted.get("ledger_status"),
            "ready_candidates": [c for c in candidates if c.get("state") == "ready_for_analysis"],
            "missing_evidence": [item for r in reviews for item in r.get("missing_evidence", [])],
            "review_required": bool(matches or reviews), "causation_proven": False}
