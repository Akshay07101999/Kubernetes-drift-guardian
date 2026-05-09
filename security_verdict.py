"""
security_verdict.py — Drift Guardian Security Verdict Engine

Human-centric advisory model. Evaluates pod configurations against
defined security controls and labels them HARDENED, SHIELDED, or RISKY.

No numeric scoring — labels are derived directly from the severity of
unresolved control violations. This avoids false precision and keeps
the output actionable for human operators.

Architecture:
  - HARD controls: non-negotiable (e.g. privileged mode, hostPID).
                   Any unresolved HARD violation → label is RISKY.
  - SOFT controls: fallback allowed, but every fallback is annotated
                   and surfaced to the human reviewer.
  - Output: structured verdict that both the YAML generator and
            dashboard can consume.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any


# ── Control Definitions ───────────────────────────────────────────────────────
# Each control defines:
#   - field:        the YAML/config key being evaluated
#   - severity:     CRITICAL | HIGH | MEDIUM | LOW
#   - hard:         True  → HARD violation, always surfaces as RISKY
#                   False → SOFT violation, annotated but may stay SHIELDED
#   - check:        lambda(config_value) → True if COMPLIANT, False if VIOLATED
#   - annotation:   the k8s annotation key stamped on the pod
#   - fallback_msg: human-readable explanation surfaced to the operator

CONTROLS = [
    {
        "id":           "privileged-mode",
        "field":        "privileged",
        "severity":     "CRITICAL",
        "hard":         True,
        "check":        lambda v: v is not True,
        "annotation":   "security.drift-guardian/privileged",
        "fallback_msg": "Container running in privileged mode. Requires manual human approval before production.",
        "cis":          "CIS 5.2.1",
    },
    {
        "id":           "host-pid",
        "field":        "hostPID",
        "severity":     "CRITICAL",
        "hard":         True,
        "check":        lambda v: v is not True,
        "annotation":   "security.drift-guardian/hostPID",
        "fallback_msg": "Pod shares host process namespace. Requires manual human approval before production.",
        "cis":          "CIS 5.2.2",
    },
    {
        "id":           "host-network",
        "field":        "hostNetwork",
        "severity":     "CRITICAL",
        "hard":         True,
        "check":        lambda v: v is not True,
        "annotation":   "security.drift-guardian/hostNetwork",
        "fallback_msg": "Pod shares host network namespace. Requires manual human approval before production.",
        "cis":          "CIS 5.2.3",
    },
    {
        "id":           "host-ipc",
        "field":        "hostIPC",
        "severity":     "CRITICAL",
        "hard":         True,
        "check":        lambda v: v is not True,
        "annotation":   "security.drift-guardian/hostIPC",
        "fallback_msg": "Pod shares host IPC namespace. Requires manual human approval before production.",
        "cis":          "CIS 5.2.4",
    },

    {
        "id":           "run-as-non-root",
        "field":        "runAsNonRoot",
        "severity":     "HIGH",
        "hard":         False,
        "check":        lambda v: v is True,
        "annotation":   "security.drift-guardian/runAsNonRoot",
        "fallback_msg": "Container still needs root to run. Prefer non-root when the image supports it.",
        "cis":          "CIS 5.2.5",
    },
    {
        "id":           "run-as-user",
        "field":        "runAsUser",
        "severity":     "LOW",
        "hard":         False,
        "check":        lambda v: v is not None and v != 0,
        "annotation":   "security.drift-guardian/runAsUser",
        "fallback_msg": "runAsUser not specified. Implicitly safe when runAsNonRoot=true, but explicit UID is preferred.",
        "cis":          "CIS 5.2.5",
    },
    {
        "id":           "allow-privilege-escalation",
        "field":        "allowPrivilegeEscalation",
        "severity":     "HIGH",
        "hard":         False,
        "check":        lambda v: v is False,
        "annotation":   "security.drift-guardian/allowPrivilegeEscalation",
        "fallback_msg": "allowPrivilegeEscalation is not explicitly set to false. Lock it down when the app tolerates it.",
        "cis":          "CIS 5.2.5",
    },
    {
        "id":           "read-only-root-filesystem",
        "field":        "readOnlyRootFilesystem",
        "severity":     "MEDIUM",
        "hard":         False,   # Fallback allowed — many apps write to disk
        "check":        lambda v: v is True,
        "annotation":   "security.drift-guardian/readOnlyRootFilesystem",
        "fallback_msg": "readOnlyRootFilesystem disabled. App writes to disk at runtime — use tmpfs mounts to mitigate.",
        "cis":          "CIS 5.2.4",
    },
    {
        "id":           "drop-all-caps",
        "field":        "drop_caps",
        "severity":     "HIGH",
        "hard":         False,
        "check":        lambda v: isinstance(v, list) and "ALL" in v,
        "annotation":   "security.drift-guardian/capabilities-drop-all",
        "fallback_msg": "Not all capabilities dropped. App requires specific kernel capabilities — see add_caps in fix YAML.",
        "cis":          "CIS 5.2.7",
    },
    {
        "id":           "wildcard-rbac",
        "field":        "rbac_verbs",
        "severity":     "CRITICAL",
        "hard":         True,
        "check":        lambda v: "*" not in (v or []),
        "annotation":   "security.drift-guardian/rbac-wildcard",
        "fallback_msg": "Wildcard (*) verb found in RBAC Role. Requires manual human approval before production.",
        "cis":          "CIS 5.1.3",
    },
    {
        "id":           "resource-limits",
        "field":        "has_resource_limits",
        "severity":     "MEDIUM",
        "hard":         False,
        "check":        lambda v: v is True,
        "annotation":   "security.drift-guardian/resourceLimits",
        "fallback_msg": "No memory limit or CPU/memory requests defined. Review resource controls before production.",
        "cis":          "CIS 5.6.1",
    },
]


@dataclass
class ControlResult:
    control_id:     str
    field:          str
    severity:       str
    hard:           bool
    compliant:      bool
    fallback_used:  bool
    annotation_key: str
    annotation_val: str
    message:        str
    justification:  str
    cis:            str


@dataclass
class SecurityVerdict:
    status:              str                     # HARDENED | SHIELDED | RISKY
    controls:            List[ControlResult] = field(default_factory=list)
    annotations:         Dict[str, str]     = field(default_factory=dict)
    critical_violations: List[str]          = field(default_factory=list)
    high_violations:     List[str]          = field(default_factory=list)
    medium_violations:   List[str]          = field(default_factory=list)
    low_violations:      List[str]          = field(default_factory=list)
    score:               float              = 100.0
    summary:             str = ""

    def as_dict(self) -> dict:
        return {
            "status":              self.status,
            "annotations":         self.annotations,
            "critical_violations": self.critical_violations,
            "high_violations":     self.high_violations,
            "medium_violations":   self.medium_violations,
            "low_violations":      self.low_violations,
            "score":               self.score,
            "summary":             self.summary,
            "controls": [
                {
                    "id":            c.control_id,
                    "severity":      c.severity,
                    "compliant":     c.compliant,
                    "fallback_used": c.fallback_used,
                    "message":       c.message,
                    "cis":           c.cis,
                }
                for c in self.controls
            ],
        }


class SecurityVerdictEngine:
    """
    Evaluates a pod/container configuration against all defined controls
    and returns a structured SecurityVerdict with a HARDENED/SHIELDED/RISKY label.

    Label logic (no numeric score):
      HARDENED  — All HARD controls pass, all SOFT controls pass.
      SHIELDED  — All HARD controls pass, but some SOFT controls have
                  fallbacks applied (e.g. writable filesystem, extra caps).
      RISKY     — One or more HARD controls are violated. Human review
                  required before production deployment.

    Usage:
        engine = SecurityVerdictEngine()
        verdict = engine.evaluate(config, fallback_fields={"readOnlyRootFilesystem"})
        print(verdict.status)
    """

    def evaluate(
        self,
        config: Dict[str, Any],
        fallback_fields: Optional[set] = None,
        container_image: str = "unknown",
        pod_name: str = "unknown",
    ) -> SecurityVerdict:

        fallback_fields = fallback_fields or set()
        control_results = []
        # scanner + image are static — status will be appended after evaluation
        annotations = {
            "security.drift-guardian/scanner": "drift-guardian-v2",
            "security.drift-guardian/image":   container_image,
        }
        critical_violations = []
        high_violations     = []
        medium_violations   = []
        low_violations      = []
        has_hard_violation  = False
        has_soft_issue      = False

        for ctrl in CONTROLS:
            field_key = ctrl["field"]
            value = config.get(field_key)
            is_fallback = False

            # ── Special derived fields ────────────────────────────────────────
            if field_key == "has_resource_limits":
                lim = config.get("lim", {})
                req = config.get("req", {})
                value = bool(lim.get("memory") or (req.get("cpu") and req.get("memory")))
            elif field_key == "rbac_verbs":
                rules = config.get("rules", [])
                verbs = []
                for rule in rules:
                    verbs.extend(rule.get("verbs", []))
                value = verbs

            is_compliant = ctrl["check"](value)

            # ── Special Logic: runAsUser is only advisory when runAsNonRoot=True ──
            if ctrl["id"] == "run-as-user":
                if config.get("runAsNonRoot") is True:
                    # runAsNonRoot already guarantees non-root execution.
                    # runAsUser not being set is informational only.
                    is_compliant = True
                    if value is None or value == 0:
                        is_fallback = True   # Annotate as advisory, not a violation
                else:
                    is_compliant = False     # No runAsNonRoot guard → real gap

            # ── Classify violation ────────────────────────────────────────────
            if not is_compliant:
                is_fallback = (field_key in fallback_fields)
                if ctrl["hard"]:
                    has_hard_violation = True
                    if ctrl["severity"] == "CRITICAL":
                        critical_violations.append(ctrl["id"])
                    else:
                        high_violations.append(ctrl["id"])
                else:
                    has_soft_issue = True
                    if ctrl["severity"] == "MEDIUM":
                        medium_violations.append(ctrl["id"])
                    else:
                        low_violations.append(ctrl["id"])

            # ── Build justification ───────────────────────────────────────────
            if is_compliant and not is_fallback:
                justification = f"OK: {ctrl['id']} is enforced."
            elif is_compliant and is_fallback:
                justification = f"ADVISORY: {ctrl['fallback_msg']}"
            else:
                justification = f"VIOLATION [{ctrl['severity']}]: {ctrl['fallback_msg']}"

            # ── Build annotation (actual value + interpretation) ──────────────
            # Annotation must reflect what IS in the deployed spec, not what
            # the engine hoped to enforce. This separates evaluation from
            # representation and keeps annotations trustworthy.
            if value is None:
                actual_display = "not-set"
            elif isinstance(value, bool):
                actual_display = str(value).lower()   # true / false
            elif isinstance(value, list):
                actual_display = ",".join(str(v) for v in value) if value else "empty"
            else:
                actual_display = str(value)

            if is_compliant and not is_fallback:
                ann_val = f"{actual_display} (enforced)"
            elif is_compliant and is_fallback:
                ann_val = f"{actual_display} (advisory)"
            elif not is_compliant and field_key in fallback_fields:
                ann_val = f"{actual_display} (fallback-required)"
            else:
                ann_val = f"{actual_display} (violation: {ctrl['severity'].lower()})"

            annotations[ctrl["annotation"]] = ann_val

            control_results.append(ControlResult(
                control_id=     ctrl["id"],
                field=          field_key,
                severity=       ctrl["severity"],
                hard=           ctrl["hard"],
                compliant=      is_compliant,
                fallback_used=  is_fallback,
                annotation_key= ctrl["annotation"],
                annotation_val= ann_val,
                message=        ctrl["fallback_msg"],
                justification=  justification,
                cis=            ctrl["cis"],
            ))

        # ── Calculate Numeric Score ───────────────────────────────────────────
        # Heuristic: Start at 100, subtract based on severity.
        # Fallbacks (verified necessity) are penalized 50% less than violations.
        score = 100.0
        score -= len(critical_violations) * 30
        score -= len(high_violations) * 20
        score -= len(medium_violations) * 10
        score -= len(low_violations) * 5
        
        # Penalize fallbacks (advisory issues)
        for c in control_results:
            if c.fallback_used and not c.compliant:
                # If it's a fallback, it was already subtracted above. 
                # Give back 50% of the penalty because it's a verified necessity.
                penalty = 30 if c.severity == "CRITICAL" else 20 if c.severity == "HIGH" else 10 if c.severity == "MEDIUM" else 5
                score += (penalty * 0.5)
        
        score = max(0.0, min(100.0, score))

        # ── Determine label ───────────────────────────────────────────────────
        # No score — label is derived from hard/soft violation presence.
        if has_hard_violation:
            status = "RISKY"
        elif has_soft_issue:
            status = "SHIELDED"
        else:
            status = "HARDENED"

        # Stamp the final status onto the annotation block (no score key)
        annotations["security.drift-guardian/status"] = status

        # ── Build summary ─────────────────────────────────────────────────────
        parts = [f"Status: {status}"]
        if critical_violations:
            parts.append(f"CRITICAL violations: {', '.join(critical_violations)}")
        if high_violations:
            parts.append(f"HIGH violations: {', '.join(high_violations)}")
        if medium_violations:
            parts.append(f"MEDIUM advisories: {', '.join(medium_violations)}")

        return SecurityVerdict(
            status=              status,
            controls=            control_results,
            annotations=         annotations,
            critical_violations= critical_violations,
            high_violations=     high_violations,
            medium_violations=   medium_violations,
            low_violations=      low_violations,
            score=               score,
            summary=             " | ".join(parts),
        )


# ── Verdict card for terminal output ─────────────────────────────────────────

def format_verdict_card(verdict: SecurityVerdict, pod_name: str) -> str:
    """Returns a human-readable advisory card for terminal output.
    No score — shows control violations grouped by severity."""
    W = 64
    lines = [
        f"  {'-' * W}",
        f"  SECURITY VERDICT: {pod_name}",
        f"  {'-' * W}",
        f"  Status : {verdict.status}",
        f"  Score  : {verdict.score}/100",
    ]

    # HARD violations — require human approval
    if verdict.critical_violations:
        lines.append(f"  [CRITICAL] {len(verdict.critical_violations)} hard violation(s) — human approval required:")
        for v in verdict.critical_violations:
            lines.append(f"    - {v}")
    if verdict.high_violations:
        lines.append(f"  [HIGH]     {len(verdict.high_violations)} hard violation(s) — human approval required:")
        for v in verdict.high_violations:
            lines.append(f"    - {v}")

    # SOFT advisories — annotated, but not blocking
    if verdict.medium_violations:
        lines.append(f"  [MEDIUM]   {len(verdict.medium_violations)} advisory note(s):")
        for v in verdict.medium_violations:
            lines.append(f"    - {v}")
    if verdict.low_violations:
        lines.append(f"  [LOW]      {len(verdict.low_violations)} advisory note(s):")
        for v in verdict.low_violations:
            lines.append(f"    - {v}")

    if verdict.status == "HARDENED":
        lines.append(f"  All controls enforced. Ready for production.")
    elif verdict.status == "SHIELDED":
        lines.append(f"  Soft advisories present. Review before production.")

    lines.append(f"  {'-' * W}")
    return "\n".join(lines)
