import math

def main(output, model_config):
    if not isinstance(output, dict):
        raise ValueError("Gemini output must be an object")
    required = ("summary", "classification", "confidence", "severity", "evidence", "mitre", "recommended_actions")
    missing = [key for key in required if key not in output]
    if missing:
        raise ValueError("Missing LLM output fields: " + ", ".join(missing))
    if not isinstance(output["summary"], str):
        raise ValueError("LLM summary must be a string")
    if output["classification"] not in ("true_positive", "false_positive", "suspicious", "insufficient_data"):
        raise ValueError("Invalid LLM classification")
    confidence = output["confidence"]
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not math.isfinite(confidence) or not 0 <= confidence <= 1:
        raise ValueError("LLM confidence must be a finite number between 0 and 1")
    if output["severity"] not in ("low", "medium", "high", "critical"):
        raise ValueError("Invalid LLM severity")
    for key in ("evidence", "mitre", "recommended_actions"):
        if not isinstance(output[key], list):
            raise ValueError("LLM " + key + " must be a list")
    if not all(isinstance(item, str) for item in output["evidence"]):
        raise ValueError("LLM evidence items must be strings")
    for item in output["mitre"]:
        if not isinstance(item, dict) or not all(isinstance(item.get(key), str) for key in ("technique_id", "name")):
            raise ValueError("Invalid LLM MITRE mapping")
    for item in output["recommended_actions"]:
        if not isinstance(item, dict):
            raise ValueError("LLM recommended actions must be objects")
        if not all(isinstance(item.get(key), str) for key in ("action", "reason")):
            raise ValueError("LLM recommended actions require string action and reason")
        if item.get("risk") not in ("low", "medium", "high") or not isinstance(item.get("requires_approval"), bool):
            raise ValueError("Invalid LLM recommended action risk or approval flag")
    for item in output["recommended_actions"]:
        item["requires_approval"] = True
    return dict(output, simulation_mode=False, model=model_config["model_name"],
                provider=model_config["model_provider"], analysis_status="completed")
