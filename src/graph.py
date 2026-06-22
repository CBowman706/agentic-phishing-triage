"""LangGraph triage pipeline: parse -> header -> content -> verdict."""

from typing import TypedDict

from langgraph.graph import END, StateGraph


class TriageState(TypedDict, total=False):
    """Shared state threaded through every node in the triage graph."""

    raw_email: str
    parsed_headers: dict
    header_analysis: dict
    content_analysis: dict
    risk_score: float
    verdict: str
    explanation: str


def parse_email(state: TriageState) -> TriageState:
    print("parse_email")
    return state


def header_agent(state: TriageState) -> TriageState:
    print("header_agent")
    return state


def content_agent(state: TriageState) -> TriageState:
    print("content_agent")
    return state


def verdict_agent(state: TriageState) -> TriageState:
    print("verdict_agent")
    return state


def build_graph():
    """Wire the four triage nodes into a sequential StateGraph."""
    graph = StateGraph(TriageState)

    graph.add_node("parse_email", parse_email)
    graph.add_node("header_agent", header_agent)
    graph.add_node("content_agent", content_agent)
    graph.add_node("verdict_agent", verdict_agent)

    graph.set_entry_point("parse_email")
    graph.add_edge("parse_email", "header_agent")
    graph.add_edge("header_agent", "content_agent")
    graph.add_edge("content_agent", "verdict_agent")
    graph.add_edge("verdict_agent", END)

    return graph.compile()


def run(raw_email: str) -> TriageState:
    """Invoke the triage graph on a raw email and return the final state."""
    app = build_graph()
    return app.invoke({"raw_email": raw_email})
