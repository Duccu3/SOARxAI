import json


def main(response):
    if not isinstance(response, dict):
        raise ValueError("Gemini HTTP response must be an object")
    status = response.get("status_code")
    if type(status) is not int:
        raise ValueError("Gemini HTTP status is missing or invalid")
    if not 200 <= status < 300:
        raise ValueError(f"Gemini HTTP {status}")

    body = response.get("data")
    if not isinstance(body, dict):
        raise ValueError("Gemini HTTP body must be a JSON object")
    feedback = body.get("promptFeedback")
    if feedback is not None and not isinstance(feedback, dict):
        raise ValueError("Gemini promptFeedback must be an object")
    if feedback and feedback.get("blockReason") not in (None, "", "BLOCK_REASON_UNSPECIFIED"):
        raise ValueError("Gemini blocked the prompt")

    candidates = body.get("candidates")
    if not isinstance(candidates, list) or len(candidates) != 1 or not isinstance(candidates[0], dict):
        raise ValueError("Gemini must return one valid candidate")
    candidate = candidates[0]
    reason = candidate.get("finishReason")
    if reason != "STOP":
        known_reasons = ("MAX_TOKENS", "SAFETY", "RECITATION", "BLOCKLIST",
                         "PROHIBITED_CONTENT", "SPII", "OTHER", "FINISH_REASON_UNSPECIFIED")
        detail = reason if reason in known_reasons else "missing or unrecognized"
        raise ValueError(f"Gemini candidate did not finish normally: {detail}")

    content = candidate.get("content")
    parts = content.get("parts") if isinstance(content, dict) else None
    if not isinstance(parts, list) or any(not isinstance(part, dict) for part in parts):
        raise ValueError("Gemini candidate must contain an array of content parts")
    chunks = [
        part["text"] for part in parts
        if part.get("thought") is not True and isinstance(part.get("text"), str)
    ]
    text = "".join(chunks)
    if not text.strip():
        raise ValueError("Gemini candidate has no response text")
    try:
        output = json.loads(text)
    except json.JSONDecodeError:
        raise ValueError("Gemini response text is not valid JSON") from None
    if not isinstance(output, dict):
        raise ValueError("Gemini structured output must be a JSON object")

    usage = body.get("usageMetadata")
    model_version = body.get("modelVersion")
    return {
        "output": output,
        "usage": usage if isinstance(usage, dict) else None,
        "model_version": model_version if isinstance(model_version, str) and model_version else None,
    }
