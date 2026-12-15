"""Measure how well Scam Shield separates scams from genuine messages.

  python eval/run_eval.py --rules-only     # free, offline baseline
  python eval/run_eval.py                  # full system (calls Claude once per example)

A prediction of "scam" or "suspicious" counts as flagging the message.
Results are printed and written to eval/RESULTS.md.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv  # noqa: E402

load_dotenv(ROOT / ".env")

from scamshield.rules import analyze_text  # noqa: E402

DATA = Path(__file__).with_name("eval_set.jsonl")


def load() -> list[dict]:
    return [json.loads(line) for line in DATA.read_text(encoding="utf-8").splitlines() if line.strip()]


def metrics(rows: list[dict]) -> dict:
    tp = sum(r["label"] == "scam" and r["flagged"] for r in rows)
    fn = sum(r["label"] == "scam" and not r["flagged"] for r in rows)
    fp = sum(r["label"] == "safe" and r["flagged"] for r in rows)
    tn = sum(r["label"] == "safe" and not r["flagged"] for r in rows)
    p = tp / (tp + fp) if tp + fp else 0.0
    rc = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * rc / (p + rc) if p + rc else 0.0
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn, "precision": p, "recall": rc, "f1": f1,
            "accuracy": (tp + tn) / len(rows)}


async def run_full(examples: list[dict], concurrency: int) -> list[dict]:
    from scamshield.analyzer import Analyzer

    analyzer = Analyzer()
    sem = asyncio.Semaphore(concurrency)

    async def one(ex: dict) -> dict:
        async with sem:
            t0 = time.perf_counter()
            a = await analyzer.check(text=ex["text"], language="auto")
            return {**ex, "pred": a.verdict, "flagged": a.verdict in ("scam", "suspicious"),
                    "scam_type_pred": a.scam_type, "headline": a.headline, "latency_s": round(time.perf_counter() - t0, 2)}

    return await asyncio.gather(*(one(ex) for ex in examples))


def run_rules(examples: list[dict]) -> list[dict]:
    out = []
    for ex in examples:
        v = analyze_text(ex["text"]).rule_verdict()
        out.append({**ex, "pred": v, "flagged": v in ("scam", "suspicious")})
    return out


def report(name: str, rows: list[dict]) -> str:
    m = metrics(rows)
    lines = [
        f"## {name}",
        "",
        f"{len(rows)} examples ({sum(r['label'] == 'scam' for r in rows)} scams, {sum(r['label'] == 'safe' for r in rows)} genuine)",
        "",
        "| Precision | Recall | F1 | Accuracy |",
        "|---|---|---|---|",
        f"| {m['precision']:.0%} | {m['recall']:.0%} | {m['f1']:.2f} | {m['accuracy']:.0%} |",
        "",
        f"Caught {m['tp']} of {m['tp'] + m['fn']} scams; wrongly flagged {m['fp']} of {m['fp'] + m['tn']} genuine messages.",
    ]
    if any("latency_s" in r for r in rows):
        lat = sorted(r["latency_s"] for r in rows)
        lines.append(f"Median response time: {lat[len(lat) // 2]:.1f}s")
    misses = [r for r in rows if r["flagged"] != (r["label"] == "scam")]
    if misses:
        lines += ["", "Mistakes:", ""]
        lines += [f"- `{r['id']}` ({r['lang']}, {r['type']}): expected **{r['label']}**, got **{r['pred']}**" for r in misses]
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules-only", action="store_true")
    ap.add_argument("--concurrency", type=int, default=4)
    args = ap.parse_args()

    examples = load()
    sections = [report("Rules only (offline baseline)", run_rules(examples))]
    if not args.rules_only:
        rows = asyncio.run(run_full(examples, args.concurrency))
        sections.append(report("Full system (rules + Claude)", rows))
        stamp = time.strftime("%Y%m%d-%H%M%S")
        Path(__file__).with_name(f"results_{stamp}.json").write_text(
            json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")

    text = "# Scam Shield evaluation\n\n" + "\n\n".join(sections) + "\n"
    print(text)
    Path(__file__).with_name("RESULTS.md").write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
