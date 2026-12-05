"""Differential Research Engine (§10): semantic behavioral comparison across roles, versions, APIs, and states."""
from __future__ import annotations

import json


class DifferentialResearchEngine:
    """Compares semantic security outcomes (authz, ownership, state delta, invariant preservation) rather than status/length alone."""

    def compare_behaviors(
        self,
        *,
        baseline: dict,
        variant: dict,
        expected_invariant: str,
        normal_business_variance_fields: list[str] | None = None,
    ) -> dict:
        """Compare two observed execution records (baseline vs variant) along semantic security dimensions.

        Each record expects:
          label, status_code, principal, resource_owner, state_before, state_after, exposed_private_markers (list), body_excerpt
        """
        ignore_fields = set(normal_business_variance_fields or ["timestamp", "request_id", "etag", "latency_ms"])

        b_status = int(baseline.get("status_code", 0))
        v_status = int(variant.get("status_code", 0))
        b_owner = baseline.get("resource_owner", "")
        v_principal = variant.get("principal", "")
        v_markers = list(variant.get("exposed_private_markers") or [])
        state_mutated = (variant.get("state_before") != variant.get("state_after")) and (variant.get("state_after") is not None)

        semantic_deltas: list[str] = []
        invariant_violated = False

        # Cross-owner / cross-tenant unauthorized exposure
        if b_owner and v_principal and v_principal != b_owner and v_status in range(200, 300):
            if v_markers:
                semantic_deltas.append(f"Unauthorized principal '{v_principal}' read private markers {v_markers} owned by '{b_owner}' (HTTP {v_status})")
                invariant_violated = True
            if state_mutated:
                semantic_deltas.append(f"Unauthorized principal '{v_principal}' mutated state owned by '{b_owner}': {variant.get('state_before')} -> {variant.get('state_after')}")
                invariant_violated = True

        # Cross-route / cross-version / cross-method authz divergence
        if b_status in (401, 403) and v_status in range(200, 300):
            if v_markers or state_mutated:
                semantic_deltas.append(f"Authorization divergence: baseline denied ({b_status}) while variant '{variant.get('label')}' succeeded ({v_status}) with real data/state effect")
                invariant_violated = True
            else:
                semantic_deltas.append(f"Status divergence ({b_status} vs {v_status}) WITHOUT observed private data or state change — requires further verification to rule out benign business difference")

        # State-machine transition violation
        if variant.get("skipped_required_state") and state_mutated:
            semantic_deltas.append(f"State transition invariant broken: skipped prerequisite state -> {variant.get('state_after')}")
            invariant_violated = True

        verdict = "invariant_violation_candidate" if invariant_violated else (
            "benign_or_inconclusive_difference" if semantic_deltas else "consistent_invariant_preserved"
        )
        return {
            "expected_invariant": expected_invariant,
            "baseline_label": baseline.get("label", "baseline"),
            "variant_label": variant.get("label", "variant"),
            "ignored_variance_fields": sorted(ignore_fields),
            "semantic_deltas": semantic_deltas,
            "invariant_violated": invariant_violated,
            "verdict": verdict,
        }
