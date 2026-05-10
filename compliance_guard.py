import re
from typing import Dict, Any, List, Tuple

class ComplianceGuard:
    """
    DRIFT GUARDIAN: COMPLIANCE GUARD
    Evaluates security configurations and LLM patches against CIS Benchmarks 
    strictly for the 5 project Use Cases (UCs).
    """

    UC_MAP = {
        "UC-01": {"id": "CIS 5.2.1 / 5.2.5", "desc": "Privileged / Privilege Escalation"},
        "UC-02": {"id": "CIS 5.1.x", "desc": "RBAC Least Privilege"},
        "UC-03": {"id": "CIS 5.3.x", "desc": "Network Segmentation"},
        "UC-05": {"id": "CIS 5.2.6", "desc": "Non-Root Containers"},
        "UC-08": {"id": "CIS 5.6.1", "desc": "Resource Limits"}
    }


    @classmethod
    def check_compliance(cls, uc_id: str, config: Dict[str, Any], patch: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        Main entry point: Checks a level config and optional LLM patch for CIS compliance.
        """
        violations = []
        
        DANGEROUS_CAPS = {"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO"}

        # 1. Base Config Checks
        if uc_id == "UC-01":
            if config.get("privileged") is True:
                violations.append("5.2.1: Privileged container enabled")
            if config.get("allowPrivilegeEscalation") is True:
                violations.append("5.2.5: allowPrivilegeEscalation is True")
            for cap in config.get("add_caps", []):
                if cap.upper() in DANGEROUS_CAPS:
                    violations.append(f"5.2.5: Dangerous capability granted: {cap}")

        elif uc_id == "UC-05":
            if config.get("runAsUser") == 0:
                violations.append("5.2.6: Container is running as root (UID 0)")
            if config.get("runAsNonRoot") is False:
                violations.append("5.2.6: runAsNonRoot is false")

        elif uc_id == "UC-08":
            if not config.get("lim") or not config.get("lim", {}).get("cpu") or not config.get("lim", {}).get("memory"):
                violations.append("5.6.1: Resource limits (CPU/Memory) are not defined")

        elif uc_id == "UC-02":
            rules = config.get("rules", [])
            for rule in rules:
                verbs = rule.get("verbs", [])
                if "*" in verbs or any(v in ["delete", "deletecollection", "patch", "update"] for v in verbs):
                    # For UC-02, we allow 'create' for some cases, but delete/patch/wildcard is non-compliant
                    violations.append("5.1.x: Overly permissive RBAC verbs (wildcard/delete/update)")
                
                resources = rule.get("resources", [])
                if "*" in resources or "secrets" in resources:
                    violations.append("5.1.x: Access to sensitive resources (wildcard/secrets)")

        elif uc_id == "UC-03":
            # Check if policy is 'Allow All'
            egress = config.get("egress", [])
            if egress and len(egress) == 1 and not egress[0]: # {} in YAML means allow all
                violations.append("5.3.x: Egress policy allows all traffic")
            
            ingress = config.get("ingress", [])
            if ingress and len(ingress) == 1 and not ingress[0]:
                violations.append("5.3.x: Ingress policy allows all traffic")

        # 2. Patch-Specific Checks (For LLM Suggestions)
        if patch:
            if patch.get("type") == "capability":
                cap = (patch.get("add") or "").upper()
                if cap in DANGEROUS_CAPS:
                    violations.append(f"5.2.5: LLM suggested dangerous capability: {cap}")

            if patch.get("type") == "volume":
                # Flag sensitive host-path mounts (e.g. docker socket, host root)
                mount = patch.get("mountPath", "")
                sensitive = ["/var/run/docker.sock", "/proc", "/sys", "/host", "/"]
                if any(mount.startswith(s) for s in sensitive):
                    violations.append(f"5.2.x: Sensitive host path mounted: {mount}")

        status = "COMPLIANT" if not violations else "NON-COMPLIANT"
        benchmark = cls.UC_MAP.get(uc_id, {}).get("id", "Unknown")
        
        return {
            "status": status,
            "benchmark": benchmark,
            "violations": violations,
            "score": 100 if not violations else max(0, 100 - (len(violations) * 20))
        }

    @classmethod
    def get_summary(cls, uc_id: str) -> str:
        info = cls.UC_MAP.get(uc_id, {"id": "N/A", "desc": "General Compliance"})
        return f"{info['id']} ({info['desc']})"
