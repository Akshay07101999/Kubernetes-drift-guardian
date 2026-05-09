"""
policy_conflict_detector.py — Drift Guardian Policy Conflict Detector

Nuanced classification of remediation outcomes:
  - NONE:    No conflicts; system reached total compliance.
  - WARNING: Trade-offs detected (Soft controls were relaxed for functionality).
  - DEADLOCK: Hard contradictions (Incompatible with mandatory security policy).

This implementation follows the priority rules:
  - HARD: Must never be violated (Privileged, runAsNonRoot, hostPID).
  - SOFT: Can fallback for app stability (readOnlyRootFilesystem, drop-caps, limits).
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from security_verdict import SecurityVerdictEngine, CONTROLS

# ── Conflict type constants ───────────────────────────────────────────────────
CONFLICT_OPERATIONAL   = "OPERATIONAL_REQUIREMENT"   # image needs X, policy forbids X
CONFLICT_MERGE_CLOBBER = "MERGE_CLOBBER"             # later UC's config overwrote earlier UC's fix

# ── Priority Mapping (extracted from security_verdict.py) ──────────────────────
# Controls marked as 'hard: True' in security_verdict.py are DEADLOCK-triggers.
# Controls marked as 'hard: False' are WARNING-triggers (trade-offs).
_HARD_CONTROLS = {c["id"] for c in CONTROLS if c.get("hard", False)}

CONTROL_OWNERSHIP: Dict[str, str] = {
    "privileged-mode":           "UC-01",
    "host-pid":                  "UC-01",
    "allow-privilege-escalation":"UC-01",
    "drop-all-caps":             "UC-01",
    # read-only-root-filesystem intentionally omitted:
    # it is a general hardening best-practice, not owned by any single UC.
    # A missing RORF is surfaced by SecurityVerdictEngine as an advisory note,
    # not as a cross-UC conflict.
    "run-as-non-root":           "UC-05",
    "run-as-user":               "UC-05",
    "resource-limits":           "UC-08",
    "wildcard-rbac":             "UC-02",
}

_INCOMPATIBLE_PAIRS: List[Dict[str, Any]] = [
    {
        "incoming_uc":  "UC-05",   # Mandate: runAsNonRoot (HARD)
        "prior_uc":     "UC-01",   # Proof:   image needs root (Level 10+)
        "trigger_field": "runAsUser",
        "trigger_value": 0,
        "severity": "CRITICAL",
        "message": (
            "UC-01 sandbox proved the image requires root (runAsUser=0) to start. "
            "UC-05 mandates non-root execution. These constraints are jointly "
            "unsatisfiable for this image -- architectural incompatibility confirmed."
        ),
    }
]

@dataclass
class ConflictEntry:
    conflict_type:  str
    severity:       str          # CRITICAL (Deadlock) | WARNING (Trade-off)
    violates_uc:    str
    caused_by_uc:   Optional[str]
    control_id:     str
    message:        str
    is_deadlock:    bool = False

@dataclass
class ConflictReport:
    status:       str                        # CLEAN | WARNING | DEADLOCK
    conflicts:    List[ConflictEntry] = field(default_factory=list)
    summary:      str = ""
    # Metrics
    total_conflicts:   int = 0
    critical_conflicts: int = 0
    warning_conflicts:  int = 0

    def is_blocking(self) -> bool:
        """Only CRITICAL (DEADLOCK) status blocks auto-apply."""
        return self.status == "DEADLOCK"

    def as_dict(self) -> dict:
        return {
            "status":            self.status,
            "total_conflicts":   self.total_conflicts,
            "critical_conflicts": self.critical_conflicts,
            "warning_conflicts":  self.warning_conflicts,
            "summary":           self.summary,
            "conflicts": [
                {
                    "conflict_type": c.conflict_type,
                    "severity":      c.severity,
                    "violates_uc":   c.violates_uc,
                    "caused_by_uc":  c.caused_by_uc,
                    "control_id":    c.control_id,
                    "message":       c.message,
                }
                for c in self.conflicts
            ],
        }

class PolicyConflictDetector:
    def __init__(self):
        self._engine = SecurityVerdictEngine()

    def preflight_check(self, incoming_uc: str, proven_requirements: Dict[str, Any]) -> ConflictReport:
        conflicts = []
        for pair in _INCOMPATIBLE_PAIRS:
            if pair["incoming_uc"] != incoming_uc:
                continue
            if proven_requirements.get(pair["trigger_field"]) == pair["trigger_value"]:
                conflicts.append(ConflictEntry(
                    conflict_type=CONFLICT_OPERATIONAL,
                    severity="CRITICAL",
                    violates_uc=incoming_uc,
                    caused_by_uc=pair["prior_uc"],
                    control_id=f"{incoming_uc.lower()}-core-mandate",
                    message=pair["message"],
                    is_deadlock=True
                ))
        return self._build_report(conflicts)

    def post_merge_check(self, successful_configs: List[Dict[str, Any]], merged_config: Dict[str, Any]) -> ConflictReport:
        successful_uc_ids = {sc["uc_id"] for sc in successful_configs}
        verdict = self._engine.evaluate(merged_config)
        conflicts = []

        for ctrl in verdict.controls:
            if ctrl.compliant:
                continue

            owning_uc = CONTROL_OWNERSHIP.get(ctrl.control_id)
            if owning_uc in successful_uc_ids:
                is_hard = ctrl.control_id in _HARD_CONTROLS
                severity = "CRITICAL" if is_hard else "WARNING"
                
                offender = self._find_offender(ctrl.control_id, successful_configs, owning_uc)
                msg = f"{ctrl.message}"
                if not is_hard:
                    msg += " (Accepted trade-off for functionality)"

                conflicts.append(ConflictEntry(
                    conflict_type=CONFLICT_MERGE_CLOBBER,
                    severity=severity,
                    violates_uc=owning_uc,
                    caused_by_uc=offender,
                    control_id=ctrl.control_id,
                    message=msg,
                    is_deadlock=is_hard
                ))
        return self._build_report(conflicts)

    def _find_offender(self, control_id: str, successful_configs: List[Dict[str, Any]], owning_uc: str) -> Optional[str]:
        field_map = {
            "run-as-non-root": "runAsNonRoot", "run-as-user": "runAsUser",
            "privileged-mode": "privileged", "host-pid": "hostPID",
            "allow-privilege-escalation": "allowPrivilegeEscalation",
            "read-only-root-filesystem": "readOnlyRootFilesystem",
            "drop-all-caps": "drop_caps", "resource-limits": "lim",
        }
        target_field = field_map.get(control_id)
        if not target_field: return None
        offender = None
        for sc in successful_configs:
            if sc["uc_id"] == owning_uc: continue
            if target_field in sc["config"]: offender = sc["uc_id"]
        return offender

    def _build_report(self, conflicts: List[ConflictEntry]) -> ConflictReport:
        critical = sum(1 for c in conflicts if c.severity == "CRITICAL")
        warning  = sum(1 for c in conflicts if c.severity == "WARNING")
        
        if critical > 0: status = "DEADLOCK"
        elif warning > 0: status = "WARNING"
        else: status = "CLEAN"

        if not conflicts:
            summary = "Policy Harmony: No conflicts detected."
        elif status == "DEADLOCK":
            summary = f"Detected {critical} critical policy contradiction(s). Manual review required."
        else:
            summary = f"Detected {warning} trade-off(s). Pod is shielded but carries minor technical debt."

        return ConflictReport(
            status=status, conflicts=conflicts, summary=summary,
            total_conflicts=len(conflicts), critical_conflicts=critical,
            warning_conflicts=warning
        )

def format_conflict_report(report: ConflictReport, resource_name: str = "") -> str:
    if report.status == "CLEAN":
        return f"  [PASS] Policy Harmony: No cross-UC conflicts ({resource_name})"
    
    W = 70
    icon = "!!" if report.status == "DEADLOCK" else "* "
    lines = [
        "",
        f"  {icon * (W // 2)}",
        f"  POLICY CONFLICT REPORT - {resource_name or 'consolidated config'}",
        f"  {icon * (W // 2)}",
        f"  Status  : {report.status}",
        f"  Summary : {report.summary}",
        ""
    ]
    for i, c in enumerate(report.conflicts, 1):
        lines.append(f"  [{c.severity}] {c.control_id} (Violates {c.violates_uc})")
        lines.append(f"    Detail: {c.message}")
        lines.append("")

    if report.status == "DEADLOCK":
        lines.append("  [BLOCKED] This pod is incompatible with mandatory security policy.")
    else:
        lines.append("  [INFO] Trade-offs accepted to maintain application availability.")
    
    lines.append(f"  {icon * (W // 2)}\n")
    return "\n".join(lines)
