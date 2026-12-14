def main(prepared, validated):
    facts = prepared["bundle"]["facts"]
    required = ("verified_host", "verified_account", "strict_correlation", "wmi_parent",
                "cmd_launches_powershell", "powershell_execution", "powershell_parent_cmd",
                "exact_parent_command_match", "within_window")
    if not all(facts.get(k) is True for k in required):
        raise ValueError("KB2 correlation evidence is insufficient")
    high = validated["classification"] == "suspicious" and (
        facts.get("downloadstring_observed") is True or facts.get("invoke_mimikatz_observed") is True)
    return {"final_priority": "high" if high else "medium",
            "disposition": "needs_investigation" if high else "needs_review",
            "analyst_review_required": True, "confirmed_compromise": False}
