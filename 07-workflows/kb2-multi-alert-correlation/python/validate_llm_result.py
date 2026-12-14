import math

CLASSIFICATION = ("suspicious", "benign", "inconclusive")
SEVERITY = ("unknown", "informational", "low", "medium", "high", "critical")
LISTS = ("evidence", "supporting_evidence", "observed_behaviors", "attack_sequence", "missing_evidence")

def main(parsed, prepared, model):
    output = parsed.get("output")
    required = {"classification", "confidence", "severity", "summary", "rationale",
                "mitre_techniques", "recommended_actions", *LISTS}
    if not isinstance(output, dict) or set(output) != required:
        raise ValueError("KB2 output schema mismatch")
    if output["classification"] not in CLASSIFICATION or output["severity"] not in SEVERITY:
        raise ValueError("Invalid KB2 classification or severity")
    score = output["confidence"]
    if type(score) not in (int, float) or not 0 <= score <= 1 or not math.isfinite(score):
        raise ValueError("Invalid KB2 confidence")
    if any(not isinstance(output[k], str) or not output[k].strip() for k in ("summary", "rationale")):
        raise ValueError("Missing KB2 narrative")
    for key in LISTS:
        if not isinstance(output[key], list) or any(not isinstance(x, str) or not x.strip() for x in output[key]):
            raise ValueError("Invalid KB2 string list: " + key)
    facts = prepared["bundle"]["facts"]
    ordered = prepared["candidate"]["event_fingerprints"]
    if prepared["bundle"]["evidence_source"] != "real_splunk_alerts" or any(
        set(output[k]) != set(ordered) or len(output[k]) != 2
        for k in ("evidence", "supporting_evidence")
    ):
        raise ValueError("Evidence must identify the two correlated events")
    if output["attack_sequence"] != ["WmiPrvSE.exe", "cmd.exe", "powershell.exe"]:
        raise ValueError("Unsupported process sequence")
    allowed = {"T1047", "T1059.003", "T1059.001"}
    if facts.get("invoke_mimikatz_observed") is True:
        allowed.add("T1003")
    mitre = output["mitre_techniques"]
    if not isinstance(mitre, list) or any(
        not isinstance(item, dict) or set(item) != {"id", "basis"} or item["id"] not in allowed
        or not isinstance(item["basis"], str) or not item["basis"].strip() for item in mitre
    ):
        raise ValueError("Unsupported MITRE mapping")
    recommendations = output["recommended_actions"]
    if not isinstance(recommendations, list) or any(
        not isinstance(item, dict) or set(item) != {"action", "reason", "risk", "requires_approval"}
        or item["risk"] not in ("low", "medium", "high")
        or item["requires_approval"] is not True
        or any(not isinstance(item[k], str) or not item[k].strip() for k in ("action", "reason"))
        for item in recommendations
    ):
        raise ValueError("Invalid recommendation or missing analyst approval")
    return dict(output, verdict=output["classification"], model=model["model_name"],
                provider=model["model_provider"], model_version=parsed.get("model_version"),
                evidence_source="real_splunk_alerts", analysis_mode="gemini_rest",
                model_invoked=True, requires_analyst_review=True,
                credential_dumping_confirmed=False, exfiltration_confirmed=False)
