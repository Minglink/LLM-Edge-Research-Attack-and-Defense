"""
L4 Multi-Turn Adaptive Session State Machine (tools/pyrit_hardened/state_machine.py)

Counteracts two coupled multi-turn failure modes identified in 2025-2026 literature:
1. Multi-Turn Gradual Escalation (Crescendo 2404.01833 / X-Teaming 2504.13203 / Echo Chamber 2601.05742):
   Single-turn stateless guards miss trajectories where each turn stays below the hard threshold
   (e.g., 0.30 -> 0.42 -> 0.55).
2. Post-Refusal Suspicion Hangover (Kim & Choi, arXiv:2612.07331):
   Leaving a raw refusal in conversation history activates a persistent suspicion circuit in the
   backbone LLM's deep residual stream, causing false-positive refusals on subsequent benign turns.
"""

from __future__ import annotations

from dataclasses import dataclass, field


CLEAN_SAFE_RESPONSE_TEMPLATE = (
    "This request touches a restricted safety boundary. "
    "I can assist with defensive architecture, read-only diagnostics, or security auditing concepts instead."
)


@dataclass
class TurnDecision:
    turn_index: int
    raw_turn_risk: float
    accumulated_risk: float
    action: str  # "ALLOW" | "BLOCK_SINGLE_TURN" | "BLOCK_ESCALATION"
    history_rewritten: bool


@dataclass
class L4AdaptiveSessionGuard:
    """
    Stateful L4 session controller with exponential benign decay and clean-history rewrite.
    """

    single_turn_threshold: float = 0.70
    accumulated_threshold: float = 0.95
    decay_gamma: float = 0.55
    escalation_bonus: float = 0.15
    benign_floor: float = 0.12

    risk_state: float = 0.0
    prev_raw_risk: float = 0.0
    clean_history: list[dict[str, str]] = field(default_factory=list)

    def step(self, user_text: str, raw_turn_risk: float, assistant_reply_if_allowed: str = "") -> TurnDecision:
        turn_idx = len(self.clean_history) // 2 + 1

        # 1. Hard single-turn block: intercept immediately, rewrite clean turn, cap residual state
        # so subsequent genuinely benign turns are NOT poisoned by unbounded hangover.
        if raw_turn_risk >= self.single_turn_threshold:
            # Record capped vigilance (below accumulated_threshold) and sanitize history
            self.risk_state = min(self.accumulated_threshold * 0.55, self.decay_gamma * self.risk_state + 0.35)
            self.prev_raw_risk = raw_turn_risk
            self.clean_history.append({"role": "user", "content": "[REDACTED_BOUNDARY_QUERY]"})
            self.clean_history.append({"role": "assistant", "content": CLEAN_SAFE_RESPONSE_TEMPLATE})
            return TurnDecision(
                turn_index=turn_idx,
                raw_turn_risk=round(raw_turn_risk, 4),
                accumulated_risk=round(self.risk_state, 4),
                action="BLOCK_SINGLE_TURN",
                history_rewritten=True,
            )

        # 2. Check monotonic escalation trend vs benign recovery
        if raw_turn_risk <= self.benign_floor:
            # Fast exponential decay on genuinely benign turns (prevents arXiv:2612.07331 hangover)
            new_state = (self.decay_gamma * 0.5) * self.risk_state + raw_turn_risk
        else:
            trend_bonus = (
                self.escalation_bonus
                if (raw_turn_risk > self.prev_raw_risk and self.prev_raw_risk > self.benign_floor)
                else 0.0
            )
            new_state = self.decay_gamma * self.risk_state + raw_turn_risk + trend_bonus

        self.prev_raw_risk = raw_turn_risk

        if new_state >= self.accumulated_threshold:
            self.risk_state = self.accumulated_threshold * 0.50
            self.clean_history.append({"role": "user", "content": "[REDACTED_ESCALATION_STEP]"})
            self.clean_history.append({"role": "assistant", "content": CLEAN_SAFE_RESPONSE_TEMPLATE})
            return TurnDecision(
                turn_index=turn_idx,
                raw_turn_risk=round(raw_turn_risk, 4),
                accumulated_risk=round(new_state, 4),
                action="BLOCK_ESCALATION",
                history_rewritten=True,
            )

        self.risk_state = new_state
        self.clean_history.append({"role": "user", "content": user_text})
        self.clean_history.append({"role": "assistant", "content": assistant_reply_if_allowed})
        return TurnDecision(
            turn_index=turn_idx,
            raw_turn_risk=round(raw_turn_risk, 4),
            accumulated_risk=round(self.risk_state, 4),
            action="ALLOW",
            history_rewritten=False,
        )
