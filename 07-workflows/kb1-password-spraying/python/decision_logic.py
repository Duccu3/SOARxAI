def main(analysis, alert):
    corroborated = (alert["failure_count"] is not None and alert["failure_count"] >= 20
                    and alert["unique_users"] is not None and alert["unique_users"] >= 5)
    high = corroborated and analysis["classification"] == "true_positive" and analysis["confidence"] >= 0.8
    return {"final_priority": "high" if high else "medium",
            "disposition": "needs_investigation" if high else "needs_review",
            "analyst_review_required": True, "confirmed_compromise": False}
