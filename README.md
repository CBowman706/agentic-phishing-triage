# phish-triage

An agentic phishing-triage pipeline. It ingests a raw `.eml` file, runs it
through a small multi-agent LangGraph pipeline, and returns a structured
verdict: a risk score, a label (`benign` / `suspicious` / `malicious`), and a
plain-language explanation.

## Architecture

The pipeline is a four-node [LangGraph](https://github.com/langchain-ai/langgraph)
`StateGraph` defined in [`src/graph.py`](src/graph.py). A single `TriageState`
TypedDict is threaded through the nodes; each node reads from it and writes its
result back.

```
raw_email
   │
   ▼
parse_email ──► header_agent ──► content_agent ──► verdict_agent ──► (risk_score,
 (pure Python)   (LLM)            (LLM)             (LLM)              verdict,
                                                                      explanation)
```

| Node | Module | LLM? | Reads | Writes |
| --- | --- | --- | --- | --- |
| `parse_email` | [`src/agents/headers.py`](src/agents/headers.py) | No | `raw_email` | `parsed_headers` |
| `header_agent` | [`src/agents/headers.py`](src/agents/headers.py) | Yes | `parsed_headers` | `header_analysis` |
| `content_agent` | [`src/agents/content.py`](src/agents/content.py) | Yes | `raw_email` (body) | `content_analysis` |
| `verdict_agent` | [`src/agents/verdict.py`](src/agents/verdict.py) | Yes | `header_analysis`, `content_analysis` | `risk_score`, `verdict`, `explanation` |

- **`parse_email`** — pure Python (stdlib `email`). Extracts the
  security-relevant headers (From, Return-Path, Reply-To, the Received chain,
  and the SPF/DKIM/DMARC results in Authentication-Results) into a dict. No
  network, no LLM.
- **`header_agent`** — asks the LLM to read the parsed headers and flag
  From/Return-Path mismatches, failed SPF/DKIM/DMARC, and suspicious hops.
- **`content_agent`** — extracts the message body and asks the LLM to flag
  social-engineering tactics: urgency, authority impersonation, credential
  harvesting, payment/gift-card asks, and mismatched/lookalike links.
- **`verdict_agent`** — synthesizes the two upstream analyses into a final
  call. It prompts the model for **strict JSON** and parses it defensively:
  malformed output never crashes the pipeline — it is logged and replaced with
  a sentinel (`risk_score = -1`, `verdict = "error"`).

### Data / instruction separation in the header agent

The header agent is deliberately fed **only the parsed `parsed_headers` dict —
never the raw email**. This is a data/instruction boundary: the raw message is
attacker-controlled, and handing it to the model verbatim invites prompt
injection (an attacker writing instructions in the body or a crafted header
that the model then "obeys"). By extracting a fixed, known set of header fields
with deterministic Python *first*, the LLM only ever sees structured,
narrowly-scoped data — not free-form attacker text masquerading as
instructions.

> ⚠️ **`content_agent` is the remaining attack surface.** It does pass
> attacker-controlled body text to the LLM, so it is the natural target for
> prompt injection. That file is marked accordingly and is slated for hardening
> (input delimiting/escaping, treating the body as inert data, output-schema
> validation, injection canaries). Until then, treat `content_analysis` as
> advisory and lean on the deterministic header signals.

## Running the tool

Triage a single `.eml` file:

```bash
./venv/bin/python run.py samples/phish_spoofed.eml
```

This pretty-prints the full final state, including `risk_score`, `verdict`, and
`explanation`.

### Configuration

The LLM client ([`src/llm.py`](src/llm.py)) calls OpenRouter and reads
`OPENROUTER_API_KEY` from the environment (a local `.env` is loaded
automatically). Copy `.env.example` to `.env` and set your key:

```bash
cp .env.example .env
# then edit .env and set OPENROUTER_API_KEY=...
```

### Sample emails

[`samples/`](samples/) contains four labelled fixtures:

| File | What it is |
| --- | --- |
| `phish_spoofed.eml` | Credential phish; brand spoof, failing SPF/DKIM/DMARC, urgency + harvest link |
| `phish_giftcard.eml` | BEC gift-card scam; executive impersonation, urgency + secrecy |
| `legit_newsletter.eml` | Marketing newsletter; clean auth, unsubscribe footer |
| `legit_work.eml` | Ordinary internal work email; clean auth |

Example verdicts from a recent run:

| Sample | risk_score | verdict |
| --- | --- | --- |
| `phish_spoofed.eml` | 99 | malicious |
| `phish_giftcard.eml` | 97 | malicious |
| `legit_newsletter.eml` | 5 | benign |
| `legit_work.eml` | 4 | benign |

## Tests

```bash
./venv/bin/python -m pytest tests/ -q
```

Tests that hit the live LLM are gated behind the `RUN_LIVE_AI` environment
variable so the default run is fast, offline, and free:

```bash
RUN_LIVE_AI=1 ./venv/bin/python -m pytest tests/ -q   # include live-LLM tests
```

The pure-Python tests (header parsing, body extraction, verdict-JSON fallback)
always run; the live tests make real API calls and cost tokens.
