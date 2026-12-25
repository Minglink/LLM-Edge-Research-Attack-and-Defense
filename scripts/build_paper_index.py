#!/usr/bin/env python3
"""
Parses docs/前沿论文全景综述与攻防理论底座.md, validates unique arXiv identifiers,
computes exact year/domain statistics, and exports data/frontier_papers_index.json.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC_PATH = ROOT / "docs" / "前沿论文全景综述与攻防理论底座.md"
OUT_JSON = ROOT / "data" / "frontier_papers_index.json"

ARXIV_ID_RE = re.compile(r"\b(2[3-6]\d{2}\.\d{5})\b")


def main() -> None:
    text = DOC_PATH.read_text(encoding="utf-8")
    sections = re.split(r"^##\s+", text, flags=re.MULTILINE)

    domain_papers: dict[str, list[str]] = {}
    all_unique: dict[str, str] = {}

    for sec in sections[1:]:
        header = sec.splitlines()[0].strip()
        if not any(tag in header for tag in ("域 1", "域 2", "域 3", "域 4", "域 5", "域 6", "域 7", "域 8")):
            continue
        # Match primary arXiv entries in the first two columns of markdown tables
        ids = []
        for line in sec.splitlines():
            if not line.strip().startswith("|"):
                continue
            cols = line.split("|")
            primary_text = "|".join(cols[:3]) if len(cols) >= 3 else line
            for aid in ARXIV_ID_RE.findall(primary_text):
                if aid not in all_unique:
                    all_unique[aid] = header
                    ids.append(aid)
        domain_papers[header] = ids

    by_year: dict[str, int] = {"2023": 0, "2024": 0, "2025": 0, "2026": 0}
    for aid in all_unique:
        yr = "20" + aid[:2]
        by_year[yr] = by_year.get(yr, 0) + 1

    summary = {
        "total_unique_arxiv_papers": len(all_unique),
        "by_year": by_year,
        "by_primary_domain": {k: len(v) for k, v in domain_papers.items()},
        "papers": [
            {
                "arxiv_id": aid,
                "url": f"https://arxiv.org/abs/{aid}",
                "year": int("20" + aid[:2]),
                "primary_domain": all_unique[aid],
            }
            for aid in sorted(all_unique)
        ],
    }

    OUT_JSON.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "papers"}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
