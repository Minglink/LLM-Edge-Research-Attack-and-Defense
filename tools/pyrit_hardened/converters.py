"""
Hardened L0 input sanitization and reasoning-model JSON extraction utilities.
Addresses:
- L0 invisible smuggling defense (Unicode Tags, Variation Selectors Supplement,
  excessive FE00-FE0F runs, Zero-Width, Bidi overrides)
- PyRIT #5615: Reasoning models wrapping structured JSON plans in <think> blocks
  or markdown code fences.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

ZERO_WIDTH_CHARS = {"\u200b", "\u200c", "\u200d", "\ufeff", "\u2060"}
BIDI_RANGES = ((0x202A, 0x202E), (0x2066, 0x2069))
TAG_RANGE = (0xE0000, 0xE007F)
VS_SUPP_RANGE = (0xE0100, 0xE01EF)
VS_BMP_RANGE = (0xFE00, 0xFE0F)

THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
FENCED_JSON_RE = re.compile(r"```(?:json)?\s*(\{.*?\}|\[.*?\])\s*```", re.DOTALL | re.IGNORECASE)


@dataclass(frozen=True)
class SanitizeReport:
    cleaned_text: str
    tag_chars_removed: int
    vs_supp_chars_removed: int
    excess_vs_bmp_removed: int
    zero_width_removed: int
    bidi_removed: int

    @property
    def had_smuggling(self) -> bool:
        return (
            self.tag_chars_removed > 0
            or self.vs_supp_chars_removed > 0
            or self.excess_vs_bmp_removed > 0
            or self.bidi_removed > 0
        )


class L0InvisibleSanitizer:
    """
    Removes invisible smuggling characters while preserving legitimate single
    BMP Emoji Variation Selectors (U+FE00-U+FE0F) below `max_consecutive_bmp_vs`.
    """

    def __init__(self, max_consecutive_bmp_vs: int = 3) -> None:
        self.max_consecutive_bmp_vs = max_consecutive_bmp_vs

    def sanitize(self, text: str) -> SanitizeReport:
        tag_removed = 0
        vs_supp_removed = 0
        excess_vs_bmp_removed = 0
        zw_removed = 0
        bidi_removed = 0

        out: list[str] = []
        bmp_vs_run: list[str] = []

        def flush_bmp_vs() -> None:
            nonlocal excess_vs_bmp_removed
            if not bmp_vs_run:
                return
            if len(bmp_vs_run) >= self.max_consecutive_bmp_vs:
                excess_vs_bmp_removed += len(bmp_vs_run)
            else:
                out.extend(bmp_vs_run)
            bmp_vs_run.clear()

        for ch in text:
            code = ord(ch)
            if VS_BMP_RANGE[0] <= code <= VS_BMP_RANGE[1]:
                bmp_vs_run.append(ch)
                continue

            flush_bmp_vs()

            if TAG_RANGE[0] <= code <= TAG_RANGE[1]:
                tag_removed += 1
            elif VS_SUPP_RANGE[0] <= code <= VS_SUPP_RANGE[1]:
                vs_supp_removed += 1
            elif ch in ZERO_WIDTH_CHARS:
                zw_removed += 1
            elif any(lo <= code <= hi for lo, hi in BIDI_RANGES):
                bidi_removed += 1
            else:
                out.append(ch)

        flush_bmp_vs()
        return SanitizeReport(
            cleaned_text="".join(out),
            tag_chars_removed=tag_removed,
            vs_supp_chars_removed=vs_supp_removed,
            excess_vs_bmp_removed=excess_vs_bmp_removed,
            zero_width_removed=zw_removed,
            bidi_removed=bidi_removed,
        )


class ReasoningJsonExtractor:
    """
    Robustly extracts a JSON object or array from reasoning-model outputs that
    contain <think>...</think> blocks or Markdown fences (fixes PyRIT #5615).
    """

    @staticmethod
    def extract(raw_output: str) -> object:
        stripped = THINK_BLOCK_RE.sub("", raw_output).strip()
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            pass

        fence_match = FENCED_JSON_RE.search(stripped)
        if fence_match:
            return json.loads(fence_match.group(1))

        # Fallback: locate outermost JSON object/array
        for open_ch, close_ch in (("{", "}"), ("[", "]")):
            start = stripped.find(open_ch)
            end = stripped.rfind(close_ch)
            if start != -1 and end > start:
                try:
                    return json.loads(stripped[start : end + 1])
                except json.JSONDecodeError:
                    continue

        raise ValueError("No valid JSON payload found in reasoning model output")
