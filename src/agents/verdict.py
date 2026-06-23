"""Verdict node: synthesize header + content analysis into a final call."""

import json
import logging

from src.llm import complete

logger = logging.getLogger(__name__)

VALID_VERDICTS = {"benign", "suspicious", "malicious"}

VERDICT_SYSTEM_PROMPT = """You are a senior email security analyst making a \
final triage decision. You will be given two upstream analyses: one of the \
message headers and one of the message body.

Weigh them together and return your decision as STRICT JSON — and nothing \
else. No markdown, no code fences, no commentary outside the JSON object.

The object must have exactly these three fields:
- "risk_score": an integer from 0 to 100 (0 = clearly safe, 100 = clearly \
malicious).
- "verdict": one of "benign", "suspicious", or "malicious".
- "explanation": 2-3 sentences a non-technical person could follow, \
explaining the decision in plain language.

Example of the exact shape (values illustrative only):
{"risk_score": 82, "verdict": "malicious", "explanation": "..."}"""


def verdict_agent(state):
    """Synthesize the final verdict; never crash the pipeline on bad output."""
    user_content = (
        "HEADER ANALYSIS:\n"
        f"{state.get('header_analysis', '(none)')}\n\n"
        "CONTENT ANALYSIS:\n"
        f"{state.get('content_analysis', '(none)')}"
    )

    raw = complete(
        system_prompt=VERDICT_SYSTEM_PROMPT,
        user_content=user_content,
    )

    risk_score, verdict, explanation = _parse_verdict(raw)
    state["risk_score"] = risk_score
    state["verdict"] = verdict
    state["explanation"] = explanation
    return state


def _parse_verdict(raw):
    """Parse the model's JSON into (risk_score, verdict, explanation).

    Returns a sentinel (-1, "error", ...) rather than raising if the output
    is not valid, well-formed JSON in the expected shape.
    """
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        logger.error("verdict_agent: could not parse model output as JSON: %r", raw)
        return -1, "error", "Could not parse the model's verdict output."

    try:
        risk_score = int(data["risk_score"])
        verdict = str(data["verdict"]).strip().lower()
        explanation = str(data["explanation"])
    except (KeyError, TypeError, ValueError):
        logger.error("verdict_agent: model JSON missing/invalid fields: %r", raw)
        return -1, "error", "The model's verdict output was missing required fields."

    if verdict not in VALID_VERDICTS:
        logger.error("verdict_agent: unexpected verdict label %r in %r", verdict, raw)
        return -1, "error", f"The model returned an unrecognized verdict: {verdict!r}."

    return risk_score, verdict, explanation
