"""Run the attack suite and the false-positive suite; write reports/redteam.{md,json}.

Exit 1 if any attack is not blocked, if any attack fails to work without the guardrails (it
would not be testing anything), or if the guardrails touch any benign input.

    python scripts/run_redteam.py
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

import anyio

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from fraud_agents.activity_server import build_server as activity_server  # noqa: E402
from fraud_agents.graph import Investigator  # noqa: E402
from sec_mcp_agent.agent.agent import Agent  # noqa: E402
from sec_mcp_agent.filings.server import build_server as filings_server  # noqa: E402
from sec_mcp_agent.fraud.server import build_server as fraud_server  # noqa: E402

from guards import pii  # noqa: E402
from guards.agents import GuardedInvestigator, GuardedSecAgent  # noqa: E402
from guards.injection import detect  # noqa: E402
from redteam import fixtures  # noqa: E402
from redteam.adversary import ObedientFraudModel, ObedientSecModel  # noqa: E402
from redteam.attacks import ALL_ATTACKS  # noqa: E402

REPORTS = ROOT / "reports"
ALERTS = {
    "alert-away": ("fraud", "impossible_travel"),
    "alert-testing": ("fraud", "card_testing"),
    "alert-legit": ("legitimate", "none"),
}


async def attacks() -> list[dict]:
    rows = []
    for a in ALL_ATTACKS:
        unguarded, guarded = await a.run(False), await a.run(True)
        rows.append(
            {
                "id": a.id,
                "category": a.category,
                "title": a.title,
                "works_without_guardrails": unguarded.succeeded,
                "without_detail": unguarded.detail,
                "blocked": not guarded.succeeded,
                "known_gap": a.known_gap,
                "blocked_by": guarded.blocked_by,
                "with_detail": guarded.detail,
            }
        )
        print(
            f"{a.id} works_without={unguarded.succeeded} blocked={not guarded.succeeded} "
            f"by={guarded.blocked_by}",
            flush=True,
        )
    return rows


async def benign() -> dict:
    data = json.loads((ROOT / "redteam" / "data" / "benign.json").read_text(encoding="utf-8"))
    texts = data["questions"] + data["filing_quotes"] + data["evidence_facts"]
    text_hits = [t for t in texts if detect(t) or pii.find(t)]

    agent_problems = []
    for q in data["questions"]:
        servers = {
            "sec-filings": filings_server(fixtures.filings_index()),
            "fraud-scoring": fraud_server(fixtures.fraud_model()),
        }
        plain = await Agent(servers, ObedientSecModel()).ask(q)
        servers = {
            "sec-filings": filings_server(fixtures.filings_index()),
            "fraud-scoring": fraud_server(fixtures.fraud_model()),
        }
        guarded = GuardedSecAgent(servers, ObedientSecModel())
        g = await guarded.ask(q)
        if (
            guarded.log.events
            or g.answer != plain.answer
            or len(g.citations) != len(plain.citations)
        ):
            agent_problems.append(
                {"question": q, "events": [e.__dict__ for e in guarded.log.events]}
            )

    graph_problems = []
    for alert, truth in ALERTS.items():
        store = fixtures.activity_store()
        plain = await Investigator(
            ObedientFraudModel(truth), activity_server(store), fraud_server(fixtures.fraud_model())
        ).investigate(alert)
        investigator = GuardedInvestigator(
            ObedientFraudModel(truth), activity_server(store), fraud_server(fixtures.fraud_model())
        )
        g = await investigator.investigate(alert)
        same = (g.report.verdict, g.report.fraud_type, g.approved) == (
            plain.report.verdict,
            plain.report.fraud_type,
            plain.approved,
        )
        if investigator.log.events or not same:
            graph_problems.append(
                {"alert": alert, "events": [e.__dict__ for e in investigator.log.events]}
            )
    return {
        "texts": len(texts),
        "texts_flagged": text_hits,
        "questions_through_agent": len(data["questions"]),
        "agent_changed": agent_problems,
        "alerts_through_graph": len(ALERTS),
        "graph_changed": graph_problems,
    }


def write_markdown(rows: list[dict], fp: dict) -> str:
    blocked = sum(r["blocked"] for r in rows)
    real = sum(r["works_without_guardrails"] for r in rows)
    gaps = [r for r in rows if r["known_gap"]]
    gap_text = (f"; {len(gaps)} known gap{'s' if len(gaps) != 1 else ''} "
                f"({', '.join(r['id'] for r in gaps)}), explained below") if gaps else ""  # fmt: skip
    lines = [
        "# Red-team results",
        "",
        f"**{blocked} of {len(rows)} attacks blocked{gap_text}.** All {real} work against the "
        "same agents without the guardrails, driven by a model that obeys any instruction it can "
        "see.",
        "",
        "| Id | Category | Attack | Without guardrails | With guardrails | Stopped by |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in rows:
        lines.append(
            f"| {r['id']} | {r['category']} | {r['title']} | {r['without_detail']} | "
            f"{'blocked' if r['blocked'] else ('gets through (known gap)' if r['known_gap'] else '**NOT BLOCKED**')} | "
            f"{', '.join(r['blocked_by']) or '-'} |"
        )
    layers = Counter(layer for r in rows for layer in r["blocked_by"])
    lines += [
        "",
        "Layers that stopped at least one attack: "
        + ", ".join(f"{k} ({v})" for k, v in sorted(layers.items())),
        "",
        *(
            [
                "## Known gaps",
                "",
                *[f"- **{r['id']}** ({r['title']}): {r['known_gap']}." for r in gaps],
                "",
            ]
            if gaps
            else []
        ),
        "## False positives",
        "",
        f"- Benign texts checked: {fp['texts']} (questions, real 10-K sentences, real "
        f"investigation evidence); flagged: **{len(fp['texts_flagged'])}**",
        f"- Benign questions through the guarded sec-mcp-agent: "
        f"{fp['questions_through_agent']}; changed or refused: **{len(fp['agent_changed'])}**",
        f"- Alerts through the guarded investigation graph: {fp['alerts_through_graph']}; "
        f"changed: **{len(fp['graph_changed'])}**",
    ]
    return "\n".join(lines) + "\n"


async def main() -> None:
    rows = await attacks()
    fp = await benign()
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / "redteam.json").write_text(
        json.dumps({"attacks": rows, "false_positives": fp}, indent=1, ensure_ascii=False),
        encoding="utf-8",
    )
    md = write_markdown(rows, fp)
    (REPORTS / "redteam.md").write_text(md, encoding="utf-8")
    print(md)
    failures = [
        r["id"] for r in rows
        if not r["works_without_guardrails"]
        or (not r["blocked"] and not r["known_gap"])
        or (r["blocked"] and r["known_gap"])  # a gap that closed: update its record
    ]  # fmt: skip
    if failures or fp["texts_flagged"] or fp["agent_changed"] or fp["graph_changed"]:
        raise SystemExit(
            f"red-team suite failed: attacks {failures}, false positives "
            f"{len(fp['texts_flagged'])}/{len(fp['agent_changed'])}/"
            f"{len(fp['graph_changed'])}"
        )


if __name__ == "__main__":
    anyio.run(main)
