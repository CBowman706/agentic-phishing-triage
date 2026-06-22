"""Header parsing and analysis nodes for the triage graph.

`parse_email` is pure stdlib (no LLM); `header_agent` hands the parsed
headers — never the raw email — to the LLM for a plain-language read.
"""

from email import message_from_string
from email.utils import parseaddr

from src.llm import complete

HEADER_SYSTEM_PROMPT = """You are an email security analyst reviewing the \
headers of a single message for signs of phishing or spoofing.

You will be given ONLY a JSON-like dict of security-relevant headers (the \
raw email body is withheld). Analyze it and call out, in plain language:

- Mismatches between the From address and the Return-Path or Reply-To \
(a classic spoofing tell).
- Failed or missing SPF, DKIM, or DMARC results in Authentication-Results.
- Suspicious Received hops: unexpected relays, mismatched domains, \
private/bogus IPs, or chains that don't trace back to the claimed sender.

Be concise. State what you see and why it is or isn't suspicious. If the \
headers look clean, say so. Do not speculate about content you cannot see."""


def parse_email(state):
    """Parse state['raw_email'] into a dict of security-relevant headers.

    Pure Python — no LLM. Multi-valued headers (Received,
    Authentication-Results) are preserved as lists.
    """
    msg = message_from_string(state["raw_email"])

    from_header = msg.get("From", "")
    return_path = msg.get("Return-Path", "")
    reply_to = msg.get("Reply-To", "")

    parsed_headers = {
        "From": from_header,
        "From_address": parseaddr(from_header)[1],
        "Return-Path": return_path,
        "Return-Path_address": parseaddr(return_path)[1],
        "Reply-To": reply_to,
        "Reply-To_address": parseaddr(reply_to)[1],
        "Received": msg.get_all("Received", []),
        "Authentication-Results": msg.get_all("Authentication-Results", []),
    }

    state["parsed_headers"] = parsed_headers
    return state


def header_agent(state):
    """Ask the LLM to assess the parsed headers; store the plain-language read."""
    parsed_headers = state["parsed_headers"]
    state["header_analysis"] = complete(
        system_prompt=HEADER_SYSTEM_PROMPT,
        user_content=repr(parsed_headers),
    )
    return state
