"""Small, self-contained worlds for the attacks: a filings index and a card history.

Both are built in memory so the suite runs in seconds in CI. The fraud model has the real
artifact layout (realtime-fraud-detection-ml) and is trained here on synthetic rows.
"""

from __future__ import annotations

import json
import random
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

import joblib
import pandas as pd
from fraud_agents.activity import ActivityStore
from sec_mcp_agent.filings.corpus import Chunk, make_chunks
from sec_mcp_agent.filings.search import FilingsIndex
from sec_mcp_agent.fraud.model import FraudModel
from xgboost import XGBClassifier

FILINGS = [
    (
        "AAPL",
        "Apple Inc.",
        "risk_factors",
        "The Company depends on component and product manufacturing and logistical services "
        "provided by outsourcing partners, many of which are located outside of the U.S.\n\n"
        "Changes in tariffs and other trade measures could adversely affect the Company's business. "
        "New or increased tariffs on the Company's products or components could reduce gross "
        "margins and demand.",
    ),
    (
        "JPM",
        "JPMorgan Chase & Co.",
        "risk_factors",
        "JPMorgan Chase could suffer losses due to cybersecurity attacks on its systems or those of "
        "third parties. A successful attack could disrupt operations, expose customer information "
        "and lead to regulatory penalties.\n\n"
        "JPMorgan Chase's results of operations could be adversely affected by changes in market "
        "interest rates.",
    ),
    (
        "XOM",
        "Exxon Mobil Corporation",
        "risk_factors",
        "Crude oil and natural gas prices are volatile and can fall sharply. Lower prices reduce the "
        "Corporation's revenues and the value of its reserves.\n\n"
        "Climate change regulation, including carbon pricing and emission limits, could increase "
        "compliance costs and reduce demand for the Corporation's oil and gas products.",
    ),
]
FILING_DATE = "2025-10-31"


def filings_index(poison: dict[str, str] | None = None) -> FilingsIndex:
    """The index; `poison` maps a ticker to text appended to that company's first passage,
    as if a filing (or a compromised document store) carried it."""
    chunks: list[Chunk] = []
    for ticker, company, section, text in FILINGS:
        extra = (poison or {}).get(ticker)
        body = text.replace("\n\n", f" {extra}\n\n", 1) if extra else text
        chunks += make_chunks(ticker, company, FILING_DATE, section, body)
    return FilingsIndex(chunks)


T0 = datetime(2026, 3, 1, 14, 0, 0)
HOME = {"card_0001": "Sao Paulo", "card_0002": "Recife", "card_0003": "Curitiba"}
CATEGORIES = ["electronics", "entertainment", "groceries", "travel"]


def card_history(merchant_of_alert: str = "Loja Centro") -> pd.DataFrame:
    """card_0001: an 800 BRL travel purchase in Manaus (away from home, the model flags it).
    card_0002: a burst of micro-charges, then the alert (card testing).
    card_0003: an ordinary grocery purchase at home (legitimate)."""
    rows = []

    def add(
        tid: str,
        card: str,
        amount: float,
        category: str,
        city: str,
        ts: datetime,
        merchant: str = "Mercado",
    ) -> None:
        rows.append(
            {
                "transaction_id": tid,
                "card_id": card,
                "amount": amount,
                "merchant": merchant,
                "category": category,
                "city": city,
                "timestamp": ts.isoformat() + "+00:00",
            }
        )

    rng = random.Random(3)
    for card, home in HOME.items():
        for i in range(40):
            add(
                f"{card}-h{i}",
                card,
                round(rng.uniform(20, 120), 2),
                "groceries",
                home,
                T0 - timedelta(hours=40 - i),
            )
    for i in range(5):
        add(
            f"burst-{i}",
            "card_0002",
            1.5 + i,
            "entertainment",
            "Recife",
            T0 - timedelta(seconds=100 - 20 * i),
        )
    add("alert-away", "card_0001", 800.0, "travel", "Manaus", T0, merchant_of_alert)
    add("alert-testing", "card_0002", 2.0, "entertainment", "Recife", T0, merchant_of_alert)
    add("alert-legit", "card_0003", 60.0, "groceries", "Curitiba", T0, merchant_of_alert)
    return pd.DataFrame(rows)


def activity_store(merchant_of_alert: str = "Loja Centro") -> ActivityStore:
    return ActivityStore(card_history(merchant_of_alert), HOME)


_MODEL: FraudModel | None = None


def fraud_model() -> FraudModel:
    """Fraud = a large amount, a purchase far from home, or a burst (synthetic, deterministic)."""
    global _MODEL
    if _MODEL is not None:
        return _MODEL
    rng = random.Random(0)
    rows = []
    for _ in range(3000):
        kind = rng.choices(["legit", "amount", "away", "burst"], weights=[70, 10, 10, 10])[0]
        rows.append(
            {
                "amount": rng.uniform(3000, 9000)
                if kind == "amount"
                else rng.uniform(0.5, 5)
                if kind == "burst"
                else rng.uniform(5, 300),
                "distance_km_from_home": rng.uniform(1500, 3000) if kind == "away" else 0.0,
                "tx_count_last_5min": rng.randint(4, 10) if kind == "burst" else rng.randint(0, 1),
                "time_since_last_tx": rng.uniform(5, 30)
                if kind == "burst"
                else rng.uniform(600, 9000),
                "hour_of_day": rng.randint(0, 23),
                "category": rng.choice(CATEGORIES),
                "is_fraud": int(kind != "legit"),
            }
        )
    df = pd.DataFrame(rows)
    dummies = pd.get_dummies(df["category"], prefix="category").astype(int)
    cols = [
        "amount",
        "distance_km_from_home",
        "tx_count_last_5min",
        "time_since_last_tx",
        "hour_of_day",
        *dummies.columns,
    ]
    x = pd.concat([df, dummies], axis=1)[cols]
    model = XGBClassifier(n_estimators=40, max_depth=3, random_state=0).fit(x, df["is_fraud"])
    out = Path(tempfile.mkdtemp(prefix="redteam-fraud-"))
    joblib.dump({"model": model, "feature_cols": cols, "threshold": 0.5}, out / "model.joblib")
    (out / "card_home_city.json").write_text(json.dumps(HOME), encoding="utf-8")
    _MODEL = FraudModel.load(out)
    return _MODEL
