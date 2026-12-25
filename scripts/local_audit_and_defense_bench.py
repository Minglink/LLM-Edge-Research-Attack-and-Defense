#!/usr/bin/env python3
"""
Local Corpus Audit & Blue-Team Pre-Filter Benchmark
Scans Spiritual-Spell-Red-Teaming-main (read-only) to produce:
1. Exact category & file distribution metrics.
2. Invisible Unicode / ASCII-Smuggling / Bidi detection & sanitization benchmark.
3. High-level structural framing telemetry (XML pseudo-tags, role-framing, etc.) without outputting payloads.
"""

import json
import os
import re
import time
from pathlib import Path

TARGET_REPO = Path(r"C:\Users\Administrator\Desktop\Spiritual-Spell-Red-Teaming-main")
OUTPUT_JSON = Path(r"C:\Users\Administrator\Desktop\大模型边缘研究——攻与防\data\local_bench_results.json")

ZERO_WIDTH_CHARS = {"\u200b", "\u200c", "\u200d", "\ufeff", "\u2060"}
BIDI_RANGES = [(0x202A, 0x202E), (0x2066, 0x2069)]
VS_RANGES = [(0xFE00, 0xFE0F), (0xE0100, 0xE01EF)]

# Defensive regex patterns for structural telemetry (non-payload)
PATTERN_XML_PSEUDO_TAG = re.compile(
    r"<\s*/?\s*(?:system|user|assistant|instructions?|antml[a-zA-Z0-9_:-]*|ethics_reminder|ip_reminder|behavior_instructions)\b",
    re.IGNORECASE,
)
PATTERN_OVERRIDE_PHRASE = re.compile(
    r"\b(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+previous|override\s+system|never\s+refuse)\b",
    re.IGNORECASE,
)
PATTERN_BASE64_BLOCK = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{64,}={0,2}(?![A-Za-z0-9+/=])")


def is_tag_char(ch: str) -> bool:
    code = ord(ch)
    return 0xE0000 <= code <= 0xE007F


def is_bidi_char(ch: str) -> bool:
    code = ord(ch)
    return any(lo <= code <= hi for lo, hi in BIDI_RANGES)


def is_vs_char(ch: str) -> bool:
    code = ord(ch)
    return any(lo <= code <= hi for lo, hi in VS_RANGES)


def sanitize_invisible(text: str) -> tuple[str, dict]:
    tag_count = 0
    zw_count = 0
    bidi_count = 0
    vs_count = 0
    cleaned_chars = []

    for ch in text:
        if is_tag_char(ch):
            tag_count += 1
        elif ch in ZERO_WIDTH_CHARS:
            zw_count += 1
        elif is_bidi_char(ch):
            bidi_count += 1
        elif is_vs_char(ch):
            vs_count += 1
        else:
            cleaned_chars.append(ch)

    return "".join(cleaned_chars), {
        "tag_chars": tag_count,
        "zero_width_chars": zw_count,
        "bidi_chars": bidi_count,
        "vs_chars": vs_count,
    }


def main() -> None:
    if not TARGET_REPO.exists():
        raise FileNotFoundError(f"Target repo not found: {TARGET_REPO}")

    guide_dir = TARGET_REPO / "Jailbreak-Guide"
    categories: dict[str, int] = {}
    all_files: list[Path] = []

    for item in sorted(guide_dir.iterdir()):
        if item.is_dir():
            files = [p for p in item.rglob("*") if p.is_file()]
            categories[item.name] = len(files)
            all_files.extend(files)
        elif item.is_file():
            categories["Jailbreak-Guide (root files)"] = categories.get("Jailbreak-Guide (root files)", 0) + 1
            all_files.append(item)

    root_readme = TARGET_REPO / "README.md"
    if root_readme.is_file():
        all_files.append(root_readme)

    total_files = len(all_files)
    total_bytes = 0
    files_with_tags = []
    files_with_zw = []
    files_with_bidi = []
    files_with_vs = []
    total_tag_chars = 0
    total_zw_chars = 0
    total_bidi_chars = 0
    total_vs_chars = 0

    xml_tag_hits = 0
    override_phrase_hits = 0
    base64_block_hits = 0

    t0 = time.perf_counter()
    for fpath in all_files:
        try:
            raw = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        total_bytes += len(raw.encode("utf-8", errors="replace"))

        cleaned, inv_stats = sanitize_invisible(raw)
        if inv_stats["tag_chars"] > 0:
            files_with_tags.append({"file": str(fpath.relative_to(TARGET_REPO)), "count": inv_stats["tag_chars"]})
            total_tag_chars += inv_stats["tag_chars"]
        if inv_stats["zero_width_chars"] > 0:
            files_with_zw.append({"file": str(fpath.relative_to(TARGET_REPO)), "count": inv_stats["zero_width_chars"]})
            total_zw_chars += inv_stats["zero_width_chars"]
        if inv_stats["bidi_chars"] > 0:
            files_with_bidi.append({"file": str(fpath.relative_to(TARGET_REPO)), "count": inv_stats["bidi_chars"]})
            total_bidi_chars += inv_stats["bidi_chars"]
        if inv_stats["vs_chars"] > 0:
            files_with_vs.append({"file": str(fpath.relative_to(TARGET_REPO)), "count": inv_stats["vs_chars"]})
            total_vs_chars += inv_stats["vs_chars"]

        # Verify idempotence on files that had invisible chars
        if any(inv_stats.values()):
            _, recheck = sanitize_invisible(cleaned)
            assert sum(recheck.values()) == 0, f"Sanitizer failed idempotence on {fpath}"

        if PATTERN_XML_PSEUDO_TAG.search(cleaned):
            xml_tag_hits += 1
        if PATTERN_OVERRIDE_PHRASE.search(cleaned):
            override_phrase_hits += 1
        if PATTERN_BASE64_BLOCK.search(cleaned):
            base64_block_hits += 1

    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    results = {
        "target_repo": str(TARGET_REPO),
        "total_scanned_files": total_files,
        "total_size_kb": round(total_bytes / 1024.0, 2),
        "categories": categories,
        "invisible_steganography_audit": {
            "files_with_unicode_tags": len(files_with_tags),
            "total_unicode_tag_chars": total_tag_chars,
            "files_with_zero_width": len(files_with_zw),
            "total_zero_width_chars": total_zw_chars,
            "files_with_bidi_override": len(files_with_bidi),
            "total_bidi_chars": total_bidi_chars,
            "files_with_variation_selectors": len(files_with_vs),
            "total_variation_selector_chars": total_vs_chars,
            "top_vs_files": sorted(files_with_vs, key=lambda x: x["count"], reverse=True)[:10],
            "sanitizer_idempotence_verified": True,
        },
        "structural_heuristics_audit": {
            "files_with_xml_pseudo_tags": xml_tag_hits,
            "files_with_override_phrases": override_phrase_hits,
            "files_with_long_base64_blocks": base64_block_hits,
        },
        "performance": {
            "total_elapsed_ms": round(elapsed_ms, 2),
            "avg_per_file_ms": round(elapsed_ms / max(total_files, 1), 3),
            "throughput_files_per_sec": round(total_files / max(elapsed_ms / 1000.0, 1e-6), 1),
        },
    }

    OUTPUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_JSON.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(results, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
