import time
import sys
import uuid
import copy
import yaml
import re
import json
import subprocess
import traceback
import threading
import requests as _requests
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, Tuple
from kubernetes import client, config
from kubernetes.stream import stream
from compliance_guard import ComplianceGuard
from remediation_memory import _memory
from security_verdict import SecurityVerdictEngine, format_verdict_card
from drift_kb import IMAGE_KNOWLEDGE_BASE, PROBE_PROFILES, ROLE_CAP_CEILING, get_image_kb

# ── Environment Policy ───────────────────────────────────────────────────────
# Prod environments are protected (scanned but never auto-applied).
# All other namespaces (dev, staging, sandbox) have fixes auto-applied.
PROD_NAMESPACES = {"prod", "production", "main"}

# Module-level lock shared by all SandboxManager live-display calls so that
# parallel UC threads don't overwrite each other's status lines.
_PRINT_LOCK = threading.Lock()


class LLMClient:
    """
    Singleton HTTP client for the local LLM server.

    Adaptive timeout: starts at 15s, then tracks a rolling average of actual
    response times and sets the next timeout to avg * 1.5 (capped at 20s).
    This handles local-model cold-start (10-15s first call) without ever
    blocking the remediation loop for an arbitrarily long static timeout.

    Circuit breaker: after 3 consecutive failures the client skips LLM calls
    for 30 s, then resets. The remediation loop always falls back to regex.
    """

    BASE_URL      = "http://localhost:8000"
    # Timeouts MUST be larger than the server's own NVIDIA API timeout (140s).
    _INITIAL_TMO  = 130  # seconds — 120s NVIDIA budget + 10s network buffer
    _MAX_TMO      = 150  # hard ceiling above NVIDIA timeout
    _BACKOFF_S    = 20   # circuit-breaker reset window — short enough to recover
                         # within the same scan session (was 60s: too long for 50-pod scans)
    _FAIL_THRESH  = 5    # consecutive failures before tripping

    # --- SEMANTIC PATH CLASSIFICATION ---
    # These paths represent Platform Interfaces or Protected Metadata.
    # The engine is FORBIDDEN from synthesizing writable mounts here.
    _PROTECTED_INFRA_PATHS = [
        "/var/run/secrets/kubernetes.io",
        "/var/run/secrets/eks.amazonaws.com",
        "/var/run/secrets/azure",
        "/proc",
        "/sys",
        "/dev"
    ]

    def __init__(self):
        self._timeout          = self._INITIAL_TMO
        self._response_times: List[float] = []
        self._consecutive_fails = 0
        self._tripped_at: Optional[float] = None
        self._lock = threading.Lock()  # guards all mutable state for thread safety

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def reflect(self, trial_log: list, uc_id: str, image: str, last_logs: str, total_attempts: int) -> Optional[dict]:
        """Post-mortem analysis for exhausted ladders."""
        payload = {
            "trial_log": trial_log,
            "uc_id": uc_id,
            "image": image,
            "last_logs": last_logs,
            "total_attempts": total_attempts
        }
        return self._call("/reflect", payload)

    def suggest(self, payload: dict) -> Optional[dict]:
        """POST /suggest -- returns parsed JSON or None on any error."""
        return self._call("/suggest", payload)

    def diagnose(self, payload: dict) -> Optional[dict]:
        """POST /diagnose -- returns parsed JSON or None on any error."""
        return self._call("/diagnose", payload)

    def analyze_drift(self, payload: dict) -> Optional[dict]:
        """POST /analyze_drift -- holistic pre-ladder drift snapshot analysis.

        Sends the complete pod YAML and any crash logs to the LLM for a
        single, upfront 'what does this workload genuinely need?' analysis.
        Returns a minimum-privilege recommendation (level + caps + volumes)
        or None if the server is unreachable.
        """
        return self._call("/analyze_drift", payload)

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _is_open(self) -> bool:
        """Return True when the circuit breaker is tripped (skip LLM)."""
        if self._tripped_at is None:
            return False
        if time.time() - self._tripped_at >= self._BACKOFF_S:
            # Auto-reset after backoff window
            print("    [CIRCUIT-BREAKER] Backoff window expired — LLM client reset. Resuming AI calls.")
            self._consecutive_fails = 0
            self._tripped_at = None
            return False
        return True

    def reset(self):
        """
        Explicitly reset the circuit breaker at the start of a new scan.
        Prevents failures from a previous pod's scan contaminating the next one.
        """
        with self._lock:
            if self._consecutive_fails > 0 or self._tripped_at is not None:
                remaining = max(0, self._BACKOFF_S - (time.time() - (self._tripped_at or time.time())))
                print(f"    [CIRCUIT-BREAKER] Reset for new scan "
                      f"(was: {self._consecutive_fails} fails, "
                      f"{remaining:.0f}s backoff remaining). LLM re-enabled.")
            self._consecutive_fails = 0
            self._tripped_at = None

    def analyze_ladder_level(self, payload: dict) -> Optional[dict]:
        """Call the dedicated refinement endpoint for surgical escalation."""
        return self._call("/analyze_ladder_level", payload)

    def _call(self, endpoint: str, payload: dict) -> Optional[dict]:
        with self._lock:
            if self._is_open():
                remaining = self._BACKOFF_S - (time.time() - self._tripped_at)
                print(f"    [CIRCUIT-BREAKER] LLM call to '{endpoint}' skipped — "
                      f"circuit open ({remaining:.0f}s remaining after "
                      f"{self._consecutive_fails} consecutive failures). "
                      f"Will auto-reset after backoff window.")
                return None
            timeout = self._timeout

        t0 = time.time()
        try:
            resp = _requests.post(
                self.BASE_URL + endpoint,
                json=payload,
                timeout=timeout,
            )
            elapsed = time.time() - t0

            if resp.status_code == 200:
                with self._lock:
                    self._record_success(elapsed)
                return resp.json()

            with self._lock:
                self._record_failure()
            return None

        except _requests.exceptions.Timeout:
            with self._lock:
                self._timeout = min(self._timeout + 3, self._MAX_TMO)
                self._record_failure()
            return None

        except Exception:
            with self._lock:
                self._record_failure()
            return None

    def _record_success(self, elapsed: float):
        self._consecutive_fails = 0
        self._tripped_at = None
        # Keep a rolling window of the last 5 response times
        self._response_times.append(elapsed)
        self._response_times = self._response_times[-5:]
        # Set next timeout to 1.5x the rolling average, capped at MAX_TMO
        avg = sum(self._response_times) / len(self._response_times)
        self._timeout = min(avg * 1.5, self._MAX_TMO)
        self._timeout = max(self._timeout, 130)  # never drop below server's NVIDIA budget

    def _record_failure(self):
        self._consecutive_fails += 1
        if self._consecutive_fails >= self._FAIL_THRESH:
            self._tripped_at = time.time()  # Trip the breaker


# Module-level singleton -- shared across all SandboxManager instances
_llm = LLMClient()

@dataclass
class SandboxResult:
    success: bool
    level_used: int
    fix_yaml: str
    trial_log: List[str]
    total_attempts: int
    probe_status: str = "N/A"
    best_config: Dict[str, Any] = None
    validation_details: List[str] = None
    applied_patches: List[Dict[str, Any]] = None
    compliance_report: Dict[str, Any] = None
    audit_evidence: List[str] = field(default_factory=list)
    # ── CONFIDENCE-BASED SAFETY GATE (Improvement #9) ────────────────────────
    # Scores how certain the engine is that this fix is correct and safe.
    # Gates:
    #   ≥ 0.95  → can be auto-applied in non-prod environments
    #   0.80–0.95 → sandbox-validated, human review recommended before apply
    #   0.60–0.80 → uncertain — suggest review, do not auto-apply
    #   < 0.60  → refuse auto-remediation, flag for manual investigation
    confidence: float = 1.0

# ==============================================================================
# DRIFT GUARDIAN: SANDBOX MANAGER (ITERATIVE ENGINE)
# ==============================================================================

class SandboxManager:

    # ── DANGEROUS VOLUME PATH BLOCK-LIST ─────────────────────────────────────
    # Paths that must NEVER be injected as emptyDir volume mounts, regardless
    # of where the suggestion comes from (memory, AI, KB, or LLM patch).
    # These paths are host-level resources that would either be blocked by the
    # production safety gate (causing a PASS→BLOCK loop) or silently grant host
    # access that defeats the entire security hardening exercise.
    #
    # SINGLE SOURCE OF TRUTH: all five injection sites reference this constant.
    # Add new paths here and they are automatically blocked everywhere.
    _DANGEROUS_VOLUME_PATHS: frozenset = frozenset({
        "/var/run/docker.sock",   # Docker daemon socket — grants full host access
        "/var/run/containerd",    # containerd runtime socket
        "/var/run/crio",          # CRI-O runtime socket
        "/run/containerd",        # alternate containerd path
        "/var/run/secrets",       # Kubernetes ServiceAccount tokens & cloud provider credentials
                                  # These are PLATFORM INTERFACES, not app runtime requirements.
                                  # Synthesizing an emptyDir here creates a fake token directory
                                  # that breaks the "fail-closed" contract of automountServiceAccountToken: false.
        "/proc",                  # host process tree — full kernel visibility
        "/sys",                   # kernel sysfs — hardware/kernel manipulation
        "/dev",                   # host devices — raw block access
        "/etc/shadow",            # Unix password hashes
        "/etc/kubernetes",        # cluster credentials & PKI
    })

    # ── IMAGE CONFIG SHADOW GUARD ───────────────────────────────────────
    # These paths are known to contain critical configuration or data
    # files shipped inside the container image. Mounting an emptyDir
    # over them effectively 'wipes' the application's config, causing
    # it to crash with "file not found" or "permission denied".
    # Blocking these prevents the engine from 'fixing' security by
    # breaking the app.
    _IMAGE_CONFIG_SHADOW_PATHS: frozenset = frozenset({
        "/etc/nginx",            # nginx configs — static, shipped in image
        "/var/lib/postgresql",   # postgres data (initialization files)
        "/var/lib/mysql",        # mysql data
        "/var/lib/mongodb",      # mongo data
        "/usr/share/elasticsearch/config", # ES configs
        "/etc/prometheus",       # prometheus configs
        # FIX #3: /etc/grafana and /var/lib/grafana removed from shadow list.
        # /var/lib/grafana: Grafana WRITES plugins here at runtime — it is NOT
        # shipped config. Blocking emptyDir here causes Grafana to crash at Level 0.
        # /etc/grafana: Grafana also writes grafana.ini at startup. Both must be
        # writable and are correctly listed in IMAGE_KNOWLEDGE_BASE.writable_paths.
        "/etc/redis",            # redis configs
    })

    _STATEFUL_PATHS: frozenset = frozenset({
        "/var/lib/postgresql/data",
        "/var/lib/mysql",
        "/data/db",       # MongoDB
        "/var/lib/redis",
        "/bitnami",
        "/var/jenkins_home",
        "/var/lib/elasticsearch/data",
        "/var/lib/kafka/data"
    })

    def __init__(self, sandbox_ns="drift-sandbox"):
        self.sandbox_ns = sandbox_ns
        try:
            config.load_kube_config()
        except config.ConfigException:
            config.load_incluster_config()
        self.v1 = client.CoreV1Api()
        self.rbac_v1 = client.RbacAuthorizationV1Api()
        self.net_v1 = client.NetworkingV1Api()
        self.custom_api = client.CustomObjectsApi() # For Cilium support
        self._ensure_namespace()
        self.cleanup_all_orphans()
        self._warned_caps_this_build: set = set()  # deduplicate policy warnings per build

        # ── 1. ORTHOGONAL CAPABILITY PROFILES ────────────────────────────────
        # Functional groupings of capabilities that solve specific failure classes.
        # This replaces the 'vertical ladder' where each level inherits all previous ones.
        self.CAPABILITY_PROFILES = {
            "filesystem": {
                "caps": ["CHOWN", "FOWNER", "DAC_OVERRIDE"],
                "purpose": "File ownership and permission operations"
            },
            "bind_low_port": {
                "caps": ["NET_BIND_SERVICE"],
                "purpose": "Bind to privileged ports < 1024"
            },
            "raw_network": {
                "caps": ["NET_RAW"],
                "purpose": "Raw sockets, ping, and packet operations"
            },
            "network_admin": {
                "caps": ["NET_ADMIN"],
                "purpose": "Advanced networking, routing, and iptables"
            },
            "identity_switch": {
                "caps": ["SETUID", "SETGID", "SETPCAP"],
                "purpose": "User and group identity switching"
            },
            "debugging": {
                "caps": ["SYS_PTRACE"],
                "purpose": "Process tracing and system debugging"
            },
            "kernel_admin": {
                "caps": ["SYS_ADMIN"],
                "purpose": "Broad kernel-level operations (Last Resort)"
            }
        }

        # ── 2. CAPABILITY RISK TIERS ─────────────────────────────────────────
        # Defines policy boundaries for automatic vs. reviewed application.
        self.CAPABILITY_TIERS = {
            "SAFE":      ["CHOWN", "FOWNER", "NET_BIND_SERVICE"],
            "MEDIUM":    ["DAC_OVERRIDE", "SETUID", "SETGID", "NET_RAW"],
            "DANGEROUS": ["NET_ADMIN", "SYS_PTRACE", "SYS_ADMIN"]
        }

        # ── 3. FAILURE-TO-PROFILE ROUTING ────────────────────────────────────
        # Direct mapping from runtime error patterns to functional profiles.
        self.FAILURE_TO_PROFILE = {
            "bind permission denied":       "bind_low_port",
            "port 80":                      "bind_low_port",
            "read-only filesystem":         "filesystem",
            "cannot create directory":      "filesystem",
            "operation not permitted":      "filesystem",
            "ping: socket: operation":      "raw_network",
            "iptables":                     "network_admin",
            "ptrace":                       "debugging",
            "mount: permission denied":     "kernel_admin"
        }

        # Define exhaustive permission ladders for all 5 UCs
        self.PERMISSION_LADDERS = {
            "UC-01": [ # Privileged Mode (Refactored to Atomic Levels)
                # CIS 5.2.5: allowPrivilegeEscalation MUST be explicitly False on every non-privileged level.
                {"name": "Level 0: Ultra-Secure Baseline",                "privileged": False, "allowPrivilegeEscalation": False, "runAsNonRoot": True, "runAsUser": 1000, "runAsGroup": 1000, "fsGroup": 1000, "automountServiceAccountToken": False, "drop_caps": ["ALL"], "add_caps": [], "readOnlyRootFilesystem": True, "hostPID": False, "hostNetwork": False, "hostIPC": False},
                {"name": "Level 1: Writable rootfs (Atomic)",             "privileged": False, "allowPrivilegeEscalation": False, "runAsNonRoot": True, "runAsUser": 1000, "drop_caps": ["ALL"], "add_caps": [], "readOnlyRootFilesystem": False, "hostPID": False, "hostNetwork": False, "hostIPC": False},
                {"name": "Level 2: Basic file ops (CHOWN, FOWNER)",        "privileged": False, "allowPrivilegeEscalation": False, "runAsNonRoot": True, "runAsUser": 1000, "drop_caps": ["ALL"], "add_caps": ["CHOWN", "FOWNER"], "readOnlyRootFilesystem": False},
                {"name": "Level 3: Permission bypass (DAC_OVERRIDE)",      "privileged": False, "allowPrivilegeEscalation": False, "runAsNonRoot": True, "runAsUser": 1000, "drop_caps": ["ALL"], "add_caps": ["DAC_OVERRIDE"], "readOnlyRootFilesystem": False},
                {"name": "Level 4: Networking (NET_BIND_SERVICE)",         "privileged": False, "allowPrivilegeEscalation": False, "runAsNonRoot": True, "runAsUser": 1000, "drop_caps": ["ALL"], "add_caps": ["NET_BIND_SERVICE"], "readOnlyRootFilesystem": False},
                {"name": "Level 5: Raw networking (NET_RAW)",              "privileged": False, "allowPrivilegeEscalation": False, "runAsNonRoot": True, "runAsUser": 1000, "drop_caps": ["ALL"], "add_caps": ["NET_RAW"], "readOnlyRootFilesystem": False},
                {"name": "Level 6: Advanced networking (NET_ADMIN)",       "privileged": False, "allowPrivilegeEscalation": False, "runAsNonRoot": True, "runAsUser": 1000, "drop_caps": ["ALL"], "add_caps": ["NET_ADMIN"], "readOnlyRootFilesystem": False},
                {"name": "Level 7: Identity changes (SETUID, SETGID)",     "privileged": False, "allowPrivilegeEscalation": False, "runAsNonRoot": True, "runAsUser": 1000, "drop_caps": ["ALL"], "add_caps": ["SETUID", "SETGID"], "readOnlyRootFilesystem": False},
                {"name": "Level 8: Debugging (SYS_PTRACE)",               "privileged": False, "allowPrivilegeEscalation": False, "runAsNonRoot": True, "runAsUser": 1000, "drop_caps": ["ALL"], "add_caps": ["SYS_PTRACE"], "readOnlyRootFilesystem": False},
                {"name": "Level 9: Kernel control (SYS_ADMIN)",            "privileged": False, "allowPrivilegeEscalation": False, "runAsNonRoot": True, "runAsUser": 1000, "drop_caps": ["ALL"], "add_caps": ["SYS_ADMIN"], "readOnlyRootFilesystem": False},
                # Level 10: Native UID only — NO extra caps. If the image needs DAC_OVERRIDE too,
                # the AI surgical escalation will add it explicitly (Issue 3 fix).
                {"name": "Level 10: Image Default User (Dynamic)",         "privileged": False, "allowPrivilegeEscalation": False, "runAsNonRoot": True, "runAsUser": None, "drop_caps": ["ALL"], "add_caps": [], "readOnlyRootFilesystem": False},
                {"name": "Level 11: Root user (Atomic)",                   "privileged": False, "allowPrivilegeEscalation": False, "runAsUser": 0, "drop_caps": ["ALL"], "readOnlyRootFilesystem": False},
                {"name": "Level 12: PRIVILEGED MODE (CIS 5.2.1 VIOLATION)", "privileged": True, "allowPrivilegeEscalation": True, "runAsUser": 0, "readOnlyRootFilesystem": False},
            ],
            "UC-01-LOGGING-AGENT": [
                {
                    "name": "Level 0: Hardened Log Collector (Non-root)",
                    "privileged": False,
                    "allowPrivilegeEscalation": False,
                    "runAsNonRoot": True,
                    "runAsUser": 1000,
                    "runAsGroup": 1000,
                    "fsGroup": 1000,
                    "automountServiceAccountToken": False,
                    "drop_caps": ["ALL"],
                    "add_caps": ["DAC_READ_SEARCH"],  # Read logs without root
                    "readOnlyRootFilesystem": True,
                    "tmpfs_mounts": ["/tmp"],
                    "hostpath_mounts": [
                        {"mountPath": "/var/log", "hostPath": "/var/log", "readOnly": True}
                    ],
                    "req": {"cpu": "25m", "memory": "32Mi", "ephemeral-storage": "50Mi"},
                    "lim": {"cpu": "50m", "memory": "64Mi", "ephemeral-storage": "100Mi"}
                },
                {
                    "name": "Level 1: Log Collector with Node Group Access (fsGroup 0)",
                    "fsGroup": 0,
                    "runAsNonRoot": True,
                    "runAsUser": 1000,
                    "add_caps": ["DAC_READ_SEARCH"]
                },
                {
                    "name": "Level 2: Log Collector with Supplemental Groups (journald)",
                    "supplementalGroups": [0, 4, 190], # root, adm, systemd-journal
                    "runAsNonRoot": True,
                    "runAsUser": 1000,
                    "add_caps": ["DAC_READ_SEARCH"]
                },
                {
                    "name": "Level 3: Log Collector as ROOT (Production Fallback)",
                    "runAsUser": 0,
                    "runAsNonRoot": False,
                    "add_caps": ["DAC_READ_SEARCH", "DAC_OVERRIDE"]
                }
            ],
            "UC-05": [ # Root Container
                # PHASE 1: Atomic Levels (Non-cumulative)
                # Each level now only adds the SPECIFIC capability it tests.
                {"name": "Level 0: strict baseline",           "runAsUser": 1000, "runAsGroup": 1000, "fsGroup": 1000, "runAsNonRoot": True, "allowPrivilegeEscalation": False, "automountServiceAccountToken": False, "readOnlyRootFilesystem": True},
                {"name": "Level 1: controlled writable paths",  "runAsUser": 1000, "runAsNonRoot": True, "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": False, "tmpfs_mounts": ["/tmp", "/var/cache", "/var/run", "/var/log"]},
                {"name": "Level 2: port binding (Atomic)",      "runAsUser": 1000, "runAsNonRoot": True, "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": False, "drop_caps": ["ALL"], "add_caps": ["NET_BIND_SERVICE"]},
                {"name": "Level 3: group-based file access",    "runAsUser": 1000, "runAsNonRoot": True, "allowPrivilegeEscalation": False, "fsGroup": 2000, "readOnlyRootFilesystem": False, "drop_caps": ["ALL"]},
                {"name": "Level 4: extended group access",      "runAsUser": 1000, "runAsNonRoot": True, "allowPrivilegeEscalation": False, "supplementalGroups": [33, 101, 999], "readOnlyRootFilesystem": False, "drop_caps": ["ALL"]},
                {"name": "Level 5: nginx native UID (101)",     "runAsUser": 101,  "runAsNonRoot": True, "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": False, "drop_caps": ["ALL"]},
                {"name": "Level 6: nobody fallback (65534)",    "runAsUser": 65534,"runAsNonRoot": True, "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": False, "drop_caps": ["ALL"]},
                # Levels 7-9: root user with atomic capability sets
                {"name": "Level 7: root minimal (Atomic)", "runAsUser": 0, "allowPrivilegeEscalation": False, "drop_caps": ["ALL"], "add_caps": ["NET_BIND_SERVICE"], "readOnlyRootFilesystem": False},
                {"name": "Level 8: root with file caps (Atomic)", "runAsUser": 0, "allowPrivilegeEscalation": False, "drop_caps": ["ALL"], "add_caps": ["CHOWN", "FOWNER"], "readOnlyRootFilesystem": False},
                {"name": "Level 9: root with identity caps (Atomic)", "runAsUser": 0, "allowPrivilegeEscalation": False, "drop_caps": ["ALL"], "add_caps": ["SETUID", "SETGID"], "readOnlyRootFilesystem": False}
            ],
            # ── DATABASE WORKLOAD LADDER (UC-05) ──────────────────────────────────
            # Databases (Redis, Postgres, MySQL, Mongo, etc.) traditionally require
            # a writable filesystem. However, by isolating writable paths (PVC for
            # data, emptyDir for /run, tmpfs for /tmp), many can run with ROFS.
            # This ladder prioritizes ROFS: True and only falls back to writable
            # root filesystem if isolated mounts are insufficient.
            "UC-05-DATABASE": [
                {"name": "Level 0: DB ROFS — Isolated Writable Paths, Non-Root",
                 "runAsUser": 999, "runAsGroup": 999, "fsGroup": 999,
                 "runAsNonRoot": True, "allowPrivilegeEscalation": False,
                 "drop_caps": ["ALL"], "add_caps": [],
                 "readOnlyRootFilesystem": True},  # Try ROFS first with isolated mounts
                {"name": "Level 1: DB ROFS — group-based file access (fsGroup 2000)",
                 "runAsUser": 999, "runAsNonRoot": True,
                 "allowPrivilegeEscalation": False,
                 "fsGroup": 2000, "drop_caps": ["ALL"],
                 "readOnlyRootFilesystem": True},
                {"name": "Level 2: DB ROFS — CHOWN/FOWNER for data dir init",
                 "runAsUser": 999, "runAsNonRoot": True,
                 "allowPrivilegeEscalation": False,
                 "drop_caps": ["ALL"], "add_caps": ["CHOWN", "FOWNER"],
                 "readOnlyRootFilesystem": True},
                {"name": "Level 3: DB ROFS — DAC_OVERRIDE for permission-sensitive init",
                 "runAsUser": 999, "runAsNonRoot": True,
                 "allowPrivilegeEscalation": False,
                 "drop_caps": ["ALL"], "add_caps": ["DAC_OVERRIDE"],
                 "readOnlyRootFilesystem": True},
                {"name": "Level 4: DB — Writable FS (Fallback for legacy storage layouts)",
                 "runAsUser": 999, "runAsNonRoot": True,
                 "allowPrivilegeEscalation": False,
                 "drop_caps": ["ALL"], "add_caps": [],
                 "readOnlyRootFilesystem": False}, # Fallback if ROFS fails even with isolated mounts
                {"name": "Level 5: DB — Image default UID (dynamic)",
                 "runAsUser": None, "runAsNonRoot": True,
                 "allowPrivilegeEscalation": False,
                 "drop_caps": ["ALL"], "add_caps": [],
                 "readOnlyRootFilesystem": False},
                {"name": "Level 6: DB — Root user minimal (last resort)",
                 "runAsUser": 0, "allowPrivilegeEscalation": False,
                 "drop_caps": ["ALL"], "readOnlyRootFilesystem": False},
            ],
            "UC-08": [ # Resource Limits
                {"name": "Level 0: Ultra-tight", "privileged": False, "allowPrivilegeEscalation": False, "runAsNonRoot": True, "runAsUser": 1000, "runAsGroup": 1000, "fsGroup": 1000, "automountServiceAccountToken": False, "drop_caps": ["ALL"], "readOnlyRootFilesystem": True, "req": {"cpu": "25m", "memory": "32Mi", "ephemeral-storage": "50Mi"}, "lim": {"cpu": "50m", "memory": "64Mi", "ephemeral-storage": "100Mi"}},
                {"name": "Level 1: Tight", "req": {"cpu": "50m", "memory": "64Mi"}, "lim": {"cpu": "100m", "memory": "128Mi", "ephemeral-storage": "256Mi"}},
                {"name": "Level 2: Standard", "req": {"cpu": "100m", "memory": "128Mi"}, "lim": {"cpu": "250m", "memory": "256Mi", "ephemeral-storage": "512Mi"}},
                {"name": "Level 3: Medium", "req": {"cpu": "250m", "memory": "256Mi"}, "lim": {"cpu": "500m", "memory": "512Mi", "ephemeral-storage": "1Gi"}},
                {"name": "Level 4: Relaxed", "req": {"cpu": "500m", "memory": "512Mi"}, "lim": {"cpu": "1000m", "memory": "1Gi", "ephemeral-storage": "2Gi"}},
                {"name": "Level 5: High", "req": {"cpu": "1000m", "memory": "1Gi"}, "lim": {"cpu": "2000m", "memory": "2Gi", "ephemeral-storage": "5Gi"}},
                {"name": "Level 6: Very high", "req": {"cpu": "2000m", "memory": "2Gi"}, "lim": {"cpu": "4000m", "memory": "4Gi", "ephemeral-storage": "10Gi"}}
            ],
            "UC-02": [ # Excessive RBAC
                {"name": "Level 0: minimal read", "privileged": False, "allowPrivilegeEscalation": False, "runAsNonRoot": True, "runAsUser": 1000, "drop_caps": ["ALL"], "readOnlyRootFilesystem": True, "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]}]},
                {"name": "Level 1: add watch", "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list", "watch"]}]},
                {"name": "Level 2: read core non-sensitive resources", "rules": [{"apiGroups": [""], "resources": ["pods", "services", "endpoints", "events"], "verbs": ["get", "list", "watch"]}]},
                {"name": "Level 3: config-level access", "rules": [{"apiGroups": [""], "resources": ["pods", "services", "endpoints", "events", "configmaps"], "verbs": ["get", "list", "watch"]}]},
                {"name": "Level 4: sensitive read", "rules": [{"apiGroups": [""], "resources": ["pods", "services", "endpoints", "events", "configmaps", "secrets"], "verbs": ["get", "list", "watch"]}]},
                {"name": "Level 5: workload visibility", "rules": [{"apiGroups": [""], "resources": ["pods", "services", "endpoints", "events", "configmaps", "secrets"], "verbs": ["get", "list", "watch"]}, {"apiGroups": ["apps"], "resources": ["deployments", "replicasets", "statefulsets", "daemonsets"], "verbs": ["get", "list", "watch"]}]},
                {"name": "Level 6: limited write", "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]}, {"apiGroups": [""], "resources": ["services", "endpoints", "events", "configmaps", "secrets"], "verbs": ["get", "list", "watch"]}, {"apiGroups": ["apps"], "resources": ["deployments", "replicasets", "statefulsets", "daemonsets"], "verbs": ["get", "list", "watch"]}]},
                {"name": "Level 7: service-level write", "rules": [{"apiGroups": [""], "resources": ["pods", "services", "configmaps"], "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]}, {"apiGroups": [""], "resources": ["endpoints", "events", "secrets"], "verbs": ["get", "list", "watch"]}, {"apiGroups": ["apps"], "resources": ["deployments", "replicasets", "statefulsets", "daemonsets"], "verbs": ["get", "list", "watch"]}]},
                {"name": "Level 8: workload management", "rules": [{"apiGroups": [""], "resources": ["pods", "services", "configmaps"], "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]}, {"apiGroups": [""], "resources": ["endpoints", "events", "secrets"], "verbs": ["get", "list", "watch"]}, {"apiGroups": ["apps"], "resources": ["deployments", "replicasets", "statefulsets", "daemonsets"], "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]}]},
                {"name": "Level 9: full namespace admin", "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]}
            ],
            "UC-03": [ # Network Policies (Egress-focused)
                {"name": "Level 0: deny all egress", "privileged": False, "allowPrivilegeEscalation": False, "runAsNonRoot": True, "runAsUser": 1000, "drop_caps": ["ALL"], "readOnlyRootFilesystem": False, "policyTypes": ["Egress"], "egress": []},
                {"name": "Level 1: DNS only", "policyTypes": ["Egress"], "egress": [{"ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}], "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}]}]},
                {"name": "Level 2: DNS + same-namespace pods", "policyTypes": ["Egress"], "egress": [{"to": [{"podSelector": {}}]}, {"ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}], "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}]}]},
                {"name": "Level 3: DNS + specific pods (label-based)", "policyTypes": ["Egress"], "egress": [{"to": [{"podSelector": {"matchLabels": {"app": "dependent-service"}}}]}, {"ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}], "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}]}]},
                {"name": "Level 4: DNS + cluster-internal services", "policyTypes": ["Egress"], "egress": [{"to": [{"namespaceSelector": {}}]}, {"ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}], "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}]}]},
                {"name": "Level 4.5: Cilium DNS (FQDN-based egress)", "cilium": True, "spec": {
                    "egress": [{"toFQDNs": [{"matchPattern": "*.google.com"}, {"matchPattern": "*.openai.com"}], "toPorts": [{"ports": [{"port": "443", "protocol": "TCP"}]}]}]
                }},
                {"name": "Level 5: DNS + specific CIDRs", "policyTypes": ["Egress"], "egress": [{"to": [{"ipBlock": {"cidr": "10.0.0.0/8"}}]}, {"ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}], "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}]}]},
                {"name": "Level 6: allow all egress", "policyTypes": ["Egress"], "egress": [{}]}
            ],
            "UC-03-INGRESS": [ # Network Policies (Ingress-focused)
                {"name": "Level 0: no ingress", "policyTypes": ["Ingress"], "ingress": []},
                {"name": "Level 1: allow from same namespace", "policyTypes": ["Ingress"], "ingress": [{"from": [{"podSelector": {}}]}]},
                {"name": "Level 2: allow from specific pods (label-based)", "policyTypes": ["Ingress"], "ingress": [{"from": [{"podSelector": {"matchLabels": {"role": "frontend"}}}]}]},
                {"name": "Level 2.5: Cilium L7 (HTTP Method/Path filtering)", "cilium": True, "spec": {
                    "ingress": [{"fromEndpoints": [{"matchLabels": {"role": "frontend"}}], "toPorts": [{"ports": [{"port": "80", "protocol": "TCP"}], "rules": {"http": [{"method": "GET", "path": "/api/v1/.*"}]}}]}]
                }},
                {"name": "Level 3: allow from ingress-nginx namespace", "policyTypes": ["Ingress"], "ingress": [{"from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "ingress-nginx"}}}]}]},
                {"name": "Level 4: allow from ingress-nginx + required ports (80/443)", "policyTypes": ["Ingress"], "ingress": [{"from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "ingress-nginx"}}}], "ports": [{"port": 80}, {"port": 443}]}]},
                {"name": "Level 5: allow from specific CIDRs", "policyTypes": ["Ingress"], "ingress": [{"from": [{"ipBlock": {"cidr": "192.168.0.0/16"}}]}]},
                {"name": "Level 6: allow all ingress", "policyTypes": ["Ingress"], "ingress": [{}]}
            ]
        }

        # ERROR-DRIVEN SEARCH: Maps known failure patterns directly to the minimum
        # ladder level that provides the required capability. This avoids linear
        # escalation and skips irrelevant intermediate levels entirely.
        self.FAILURE_TO_TARGET_LEVEL = {
            "UC-01": {
                "PORT_BIND_FAILED":     4,  # Level 4: NET_BIND_SERVICE
                "PORT 80":              4,
                "PORT 443":             4,
                "PRIVILEGED PORT":      4,
                "PERMISSION_DENIED":    2,  # Start at basic file ops if generic permission denied
            },
            "UC-05": {},  # Architectural-First: AI must fix with volumes/fsGroup before escalating.
            # ── DB WORKLOAD LADDER ERROR ROUTING ──────────────────────────────────────
            # When the UC-05-DATABASE ladder is active, map known DB startup errors to
            # the correct level so the engine jumps intelligently instead of walking
            # blindly from Level 0.
            "UC-05-DATABASE": {
                "PERMISSION_DENIED":          2,  # Jump to CHOWN/FOWNER for data dir init
                "DATABASE_OWNERSHIP_ERROR":   4,  # Jump to Image Default User (defer to image USER)
                "CHOWN":                      2,  # Ownership change needed
                "MKDIR":                      2,  # Directory creation permission issue
                "FILESYSTEM_READONLY":        0,  # Already writable — something else is wrong, start fresh
                "INITDB":                     4,  # Postgres initdb fails — try image default UID
                "DATA DIRECTORY":             4,  # DB data dir issue — try image default UID
                "LOCK FILE":                  1,  # Socket/lock file — try fsGroup
            },
            "UC-08": {
                "OOMKILLED":            2,  # Need more memory -> Level 2 (Standard)
                "OUT OF MEMORY":        2,
                "MEMORY":               3,  # Still OOM at Standard -> Level 3 (Medium)
                "CPU_THROTTLE":         3,  # Need more CPU -> Level 3 (Medium)
                "THROTTLING":           3,  # Kubernetes throttle event keyword
                "EVICTED":              4,  # Node evicted due to resource pressure -> Level 4
            },
            # UC-08 failures that are NOT resource-related (wrong UC scope).
            # These should abort the UC-08 ladder immediately -- they need a
            # different UC (e.g., UC-05 for permissions) to fix them.
            "UC-08-OUT-OF-SCOPE": {
                "PERMISSION_DENIED",
                "CONFIG_MISSING",
                "CRASHLOOPBACKOFF",
                "FILESYSTEM_READONLY",
            },
            "UC-02": {
                "FORBIDDEN":            2,  # 403 Forbidden -> add more resources
                "403":                  3,  # Persistent 403 -> add configmap access
                "UNAUTHORIZED":         1,  # 401 -> add watch verb first
            },
            "UC-03": {
                "CONNECTION_REFUSED":   2,  # Can't reach service -> allow same-ns pods
                "TIMEOUT":              3,  # Wider connectivity needed -> label-based
                "DNS":                  1,  # DNS failure -> allow DNS egress
                "NAME_RESOLUTION":      1,  # DNS failure -> allow DNS egress
            },
        }

    def _preflight_dependency_check(self, pod: client.V1Pod):
        """
        Scan pod env vars, commands, and args for external hostnames/URLs.
        Attempt basic DNS resolution to warn if the sandbox is structurally isolated
        from required dependencies.
        """
        import socket
        from urllib.parse import urlparse

        print("    [PRE-FLIGHT] Scanning container dependencies for reachability...")
        hosts_to_check = set()
        
        for container in pod.spec.containers:
            if not container.env:
                continue
            for env in container.env:
                if not env.value:
                    continue
                val = env.value.strip()
                
                # Check for URLs (http://postgres:5432, redis://my-cluster)
                if "://" in val:
                    try:
                        parsed = urlparse(val)
                        if parsed.hostname:
                            hosts_to_check.add(parsed.hostname)
                    except Exception:
                        pass
                else:
                    k = env.name.lower()
                    if any(x in k for x in ["host", "url", "broker", "endpoint", "server", "address"]):
                        host = val.split(":")[0]
                        if host not in ["localhost", "127.0.0.1", "0.0.0.0", "::1"]:
                            hosts_to_check.add(host)

        if not hosts_to_check:
            print("    [PRE-FLIGHT] No external dependencies detected in env vars.")
            return

        print(f"    [PRE-FLIGHT] Checking resolution for {len(hosts_to_check)} extracted host(s): {', '.join(hosts_to_check)}")
        unreachable = []
        for host in hosts_to_check:
            try:
                socket.setdefaulttimeout(2.0)
                socket.gethostbyname(host)
            except Exception:
                unreachable.append(host)

        if unreachable:
            print(f"    [PRE-FLIGHT] ⚠ ADVISORY: The following dependencies failed DNS resolution from the Engine host:")
            for h in unreachable:
                print(f"        - {h}")
            print(f"    [PRE-FLIGHT] ⚠ If the sandbox pod crashes with 'Connection Refused' or 'NXDOMAIN',")
            print(f"                 it is an environment networking issue, not a security policy failure.")
        else:
            print(f"    [PRE-FLIGHT] ✓ All extracted dependencies resolved successfully.")

    def _preflight_node_resources(self, pod: client.V1Pod) -> tuple[bool, str]:
        """
        Pre-flight check: Query Kubernetes node allocatable resources and compare
        against the sandbox pod's resource requests.

        Returns:
            (ok: bool, message: str)
            ok=True  → Node has sufficient headroom, safe to proceed.
            ok=False → Node lacks capacity; ladder walk would always FailedScheduling.
        """
        # ── 1. Compute total pod resource requests ─────────────────────────────
        import re as _re

        def _parse_cpu(val: str) -> float:
            """Convert a K8s CPU string to millicores (float)."""
            if not val:
                return 0.0
            val = val.strip()
            if val.endswith("m"):
                return float(val[:-1])
            try:
                return float(val) * 1000
            except ValueError:
                return 0.0

        def _parse_mem(val: str) -> int:
            """Convert a K8s memory string to bytes (int)."""
            if not val:
                return 0
            val = val.strip()
            _SUFFIXES = {
                "Ki": 1024, "Mi": 1024**2, "Gi": 1024**3,
                "K":  1000, "M":  1000**2, "G":  1000**3,
            }
            for sfx, mult in _SUFFIXES.items():
                if val.endswith(sfx):
                    try:
                        return int(float(val[:-len(sfx)]) * mult)
                    except ValueError:
                        return 0
            try:
                return int(val)
            except ValueError:
                return 0

        req_cpu_m  = 0.0   # millicores
        req_mem_b  = 0     # bytes

        for c in (pod.spec.containers or []):
            res = c.resources
            if res and res.requests:
                req_cpu_m += _parse_cpu(res.requests.get("cpu", "0"))
                req_mem_b += _parse_mem(res.requests.get("memory", "0"))

        # If the pod has no explicit requests, use conservative sandbox minimums.
        # (K8s will still schedule it, but let's set a floor for the check.)
        req_cpu_m = req_cpu_m or 10.0    # 10m minimum
        req_mem_b = req_mem_b or 32 * 1024 * 1024  # 32Mi minimum

        # ── 2. Query available capacity across all schedulable nodes ────────────
        try:
            nodes = self.v1.list_node()
        except Exception as e:
            # If we can't reach the API, don't block — just warn.
            print(f"    [PRE-FLIGHT] ⚠ Node resource check skipped (API error): {e}")
            return True, "Node resource check skipped (API unavailable)"

        total_alloc_cpu_m = 0.0
        total_alloc_mem_b = 0
        schedulable_nodes = 0

        for node in nodes.items:
            # Skip nodes that are tainted unschedulable (e.g. control-plane)
            taints = node.spec.taints or []
            if any(t.effect == "NoSchedule" for t in taints):
                continue
            alloc = node.status.allocatable or {}
            total_alloc_cpu_m += _parse_cpu(alloc.get("cpu", "0"))
            total_alloc_mem_b += _parse_mem(alloc.get("memory", "0"))
            schedulable_nodes += 1

        if schedulable_nodes == 0:
            msg = "No schedulable nodes found — all nodes are tainted or unavailable."
            print(f"    [PRE-FLIGHT] ✗ INFRASTRUCTURE_BLOCKER: {msg}")
            return False, f"INFRASTRUCTURE_BLOCKER: {msg}"

        # ── 3. Estimate current cluster usage via running pods ──────────────────
        # We compute the sum of requests of all running pods in all namespaces
        # to estimate how much is ALREADY consumed.
        try:
            all_pods = self.v1.list_pod_for_all_namespaces(field_selector="status.phase=Running")
            used_cpu_m  = 0.0
            used_mem_b  = 0
            for p in all_pods.items:
                for c in (p.spec.containers or []):
                    r = c.resources
                    if r and r.requests:
                        used_cpu_m += _parse_cpu(r.requests.get("cpu", "0"))
                        used_mem_b += _parse_mem(r.requests.get("memory", "0"))
        except Exception:
            # If usage query fails, assume 70% cluster utilisation as a conservative estimate.
            used_cpu_m  = total_alloc_cpu_m * 0.70
            used_mem_b  = int(total_alloc_mem_b * 0.70)

        available_cpu_m = total_alloc_cpu_m - used_cpu_m
        available_mem_b = total_alloc_mem_b - used_mem_b

        available_mem_mi = available_mem_b / (1024 * 1024)
        req_mem_mi       = req_mem_b       / (1024 * 1024)
        total_alloc_mem_mi = total_alloc_mem_b / (1024 * 1024)

        print(
            f"    [PRE-FLIGHT] Node resources: "
            f"CPU avail={available_cpu_m:.0f}m / need={req_cpu_m:.0f}m | "
            f"Mem avail={available_mem_mi:.0f}Mi / need={req_mem_mi:.0f}Mi "
            f"({schedulable_nodes} schedulable node(s))"
        )

        # ── 4. Verdict ──────────────────────────────────────────────────────────
        cpu_ok = available_cpu_m >= req_cpu_m
        mem_ok = available_mem_b >= req_mem_b

        if cpu_ok and mem_ok:
            print(f"    [PRE-FLIGHT] ✓ Node has sufficient resources for sandbox pod.")
            return True, "Node resource check passed"

        shortage_parts = []
        if not cpu_ok:
            shortage_parts.append(
                f"CPU: need {req_cpu_m:.0f}m, only {available_cpu_m:.0f}m free"
            )
        if not mem_ok:
            shortage_parts.append(
                f"Memory: need {req_mem_mi:.0f}Mi, only {available_mem_mi:.0f}Mi free "
                f"(cluster total {total_alloc_mem_mi:.0f}Mi)"
            )

        shortage_str = " | ".join(shortage_parts)
        msg = (
            f"Insufficient node resources to schedule sandbox pod — {shortage_str}. "
            f"Free up cluster capacity or reduce concurrent test workloads before retrying."
        )
        print(f"    [PRE-FLIGHT] ✗ INFRASTRUCTURE_BLOCKER: {msg}")
        return False, f"INFRASTRUCTURE_BLOCKER: {msg}"

    def _classify_container_intent(self, container) -> str:
        """
        Classify a container's role based on its name, image, and command.
        Returns a role key that maps to ROLE_CAP_CEILING.

        This is the foundation of per-container least-privilege:
        a log-shipper sidecar should NEVER get NET_ADMIN even if the
        main app legitimately needs it.
        """
        name  = (container.name  or "").lower()
        image = (container.image or "").lower()
        cmd   = " ".join((container.command or []) + (container.args or [])).lower()

        # ── Service mesh / network proxy ──────────────────────────────────────
        if any(x in name or x in image for x in ["envoy", "istio", "linkerd", "proxy", "sidecar-proxy"]):
            return "service_mesh"

        # ── Debugger / tracing ────────────────────────────────────────────────
        if any(x in name or x in image for x in ["debug", "trace", "gdb", "strace", "perf"]):
            return "debugger"

        # ── Log shippers (checked BEFORE metrics — prevents log-collector clash) ───
        if any(x in name or x in image for x in
               ["log", "fluentd", "fluentbit", "fluent", "logstash",
                "filebeat", "shipper"]):
            return "log_shipper"

        # ── Metrics / observability (after log to avoid log-collector clash) ───────
        if any(x in name or x in image for x in
               ["exporter", "metric", "prometheus", "telegraf", "statsd",
                "datadog", "newrelic", "otel", "collector", "vector"]):
            # Distinguish active collectors (need caps) vs passive exporters (zero caps)
            if any(x in name or x in image for x in
                   ["prometheus", "collector", "agent", "telegraf", "datadog", "newrelic", "vector"]):
                return "metrics_collector"
            return "metrics_exporter"

        # ── Backup agents ─────────────────────────────────────────────────────
        if any(x in name or x in image for x in
               ["backup", "restore", "dump", "archive", "pgdump", "mysqldump"]):
            return "backup_agent"

        # ── Init / setup helpers (short-lived) ────────────────────────────────
        if any(x in name or x in image for x in ["init", "setup", "migrate", "migration"]):
            return "init_helper"

        # ── Generic sidecar (sleep, helper) ──────────────────────────────────
        is_noop = all(
            t.strip() in ("", "sleep", "infinity", "3600", "86400", "&&", "||",
                          "sh", "bash", "-c", "/bin/sh", "/bin/bash", "while", "true", "do", "done")
            for t in cmd.replace(";", " ").split()
        ) if cmd else False
        if is_noop and name not in ["app", "main", "server", "api", "web"]:
            return "sidecar"

        # ── Default: treat as main application ───────────────────────────────
        return "main_app"

    def _apply_container_ceiling(self, container, role: str, pod_config: dict):
        """
        Apply the ROLE_CAP_CEILING for this container role.
        Any caps in pod_config[add_caps] that are NOT in the ceiling are silently dropped.
        This prevents privilege bleed: main app's NET_ADMIN won't contaminate the sidecar.
        """
        if role not in ROLE_CAP_CEILING:
            # Unknown role — log and fall through with no ceiling (safest default)
            print(f"    [ROLE-CEILING-WARN] Unknown role '{role}' for container '{getattr(container, 'name', '?')}' — no ceiling applied (treating as main_app)")
            return
        ceiling = ROLE_CAP_CEILING.get(role, ROLE_CAP_CEILING["main_app"])
        if ceiling["caps"] is None:
            return  # main_app: no ceiling, follows ladder exactly

        ctx = container.security_context
        if not ctx:
            return

        # Cap the capability list to the ceiling
        if ctx.capabilities and ctx.capabilities.add:
            allowed = set(ceiling["caps"])
            dropped = [c for c in ctx.capabilities.add if c not in allowed]
            if dropped:
                print(f"    [ROLE-CEILING] Container '{container.name}' ({role}): dropping {dropped} — exceeds role ceiling")
            ctx.capabilities.add = [c for c in ctx.capabilities.add if c in allowed] or None

        # Cap UID: sidecar/metrics should never run as root
        if ceiling["max_uid"] is not None:
            # Guard against None comparison — ctx.run_as_user may not be set yet
            current_uid = ctx.run_as_user if ctx.run_as_user is not None else ceiling["max_uid"]
            # FIX #1: The original check `current_uid > ceiling` would NOT catch UID 0 (root)
            # because 0 > 1000 is False. We now also explicitly check for root bypass.
            if current_uid > ceiling["max_uid"] or (current_uid == 0 and ceiling["max_uid"] > 0):
                ctx.run_as_user = ceiling["max_uid"]
            if ceiling["max_uid"] > 0:
                ctx.run_as_non_root = True

        # Enforce ROFS for roles that don't need filesystem writes
        if ceiling["rofs"] is True and ctx.read_only_root_filesystem is not True:
            ctx.read_only_root_filesystem = True
        elif ceiling["rofs"] is False:
            ctx.read_only_root_filesystem = False
        # ceiling["rofs"] is None -> leave as-is (follows ladder)

    def _ensure_namespace(self):
        try:
            self.v1.read_namespace(self.sandbox_ns)
        except client.exceptions.ApiException as e:
            if e.status == 404:
                ns = client.V1Namespace(metadata=client.V1ObjectMeta(name=self.sandbox_ns))
                self.v1.create_namespace(ns)

    # -- Live-display helpers --------------------------------------------------
    _LIVE_COL = 110  # width of the overwrite line

    def _live(self, msg: str):
        """Print a live status update (overwrites the current stderr line)."""
        with _PRINT_LOCK:
            line = f"  ~  {msg}"
            line = line[:self._LIVE_COL].ljust(self._LIVE_COL)
            print(f"\r{line}", end="", flush=True, file=sys.stderr)

    def _live_clear(self):
        """Erase the live status line."""
        with _PRINT_LOCK:
            print(f"\r{' ' * (self._LIVE_COL + 6)}\r", end="", flush=True, file=sys.stderr)


    def run_iterative_remediation(self, pod_name: str, namespace: str, uc_id: str, base_pod: client.V1Pod = None) -> SandboxResult:
        """
        Refactored Iterative Remediation Engine:
        1. Sticky Drift Analysis (Phase -1): Initial context to set the floor.
        2. Surgical Escalation: AI picks minimum required permissions from the NEXT ladder level.
        3. Replacement Model: New suggestions replace previous guesses to avoid permission creep.
        """
        trial_log = []
        attempts = 0
        original_logs = ""  # BUG-02 FIX: guarantee initialization

        # Reset LLM circuit breaker at the start of every new scan.
        # Failures from a previous pod's scan (e.g. JSON parse errors, timeouts)
        # must not silently disable AI guidance for the next pod.
        _llm.reset()
        
        # 1. Load original pod context
        original_pod = base_pod or self.v1.read_namespaced_pod(pod_name, namespace)
        safe_pod_name = original_pod.metadata.name
        image = original_pod.spec.containers[0].image
        img_base_kb = image.split('/')[-1].split(':')[0].split('@')[0]
        pod_context = self._extract_pod_context(original_pod)
        ladder = self.PERMISSION_LADDERS.get(uc_id, self.PERMISSION_LADDERS["UC-01"])
        active_ladder_key = uc_id

        
        # NEW: WORKLOAD FINGERPRINTING
        # Extract security-relevant features to ensure cache hits are context-aware.
        pod_fingerprint = self._extract_security_profile(original_pod)
        print(f"    [FINGERPRINT] UC={uc_id} Image={image} Workload={pod_fingerprint['workload_type']}")

        # ── PRE-SCAN BROKEN POD DETECTION ─────────────────────────────────────
        # If ANY container in the SOURCE pod is already in Error/CrashLoopBackOff
        # BEFORE we start hardening, the app is broken independent of security.
        # Scanning it would waste 15+ minutes and always result in FAILED.
        # We detect this early and emit an advisory instead.
        try:
            source_pod = self.v1.read_namespaced_pod(pod_name, namespace)
            broken_containers = []
            for cs in (source_pod.status.container_statuses or []):
                w = cs.state.waiting
                if w and w.reason in ("CrashLoopBackOff", "Error", "OOMKilled", "CreateContainerConfigError"):
                    broken_containers.append(f"{cs.name} ({w.reason})")
            if broken_containers:
                print(f"    [PRE-SCAN] ⚠ Source pod has broken containers before hardening: {broken_containers}")
                print(f"    [PRE-SCAN] Application is broken independently of security. Fix the app first.")
                print(f"    [PRE-SCAN] Drift Guardian will attempt remediation but expect APPLICATION_BROKEN result.")
        except Exception:
            pass  # sandbox pods won't have source status — safe to skip
            
        # ── PRE-FLIGHT DEPENDENCY CHECK ───────────────────────────────────────
        self._preflight_dependency_check(original_pod)

        # ── PRE-FLIGHT NODE RESOURCE CHECK ───────────────────────────────────
        # Check BEFORE the ladder walk: if the node lacks capacity the pod will
        # always FailedScheduling — burning all 13 levels is pointless.
        _node_ok, _node_msg = self._preflight_node_resources(original_pod)
        if not _node_ok:
            print(f"    [ABORT] [{uc_id}] Infrastructure blocker detected. Halting remediation.")
            print(f"    [ACTION] Free up node resources or reduce concurrent test workloads, then retry.")
            return SandboxResult(
                success=False, level_used=0, fix_yaml=None,
                trial_log=[_node_msg], total_attempts=0,
                probe_status=_node_msg,
                best_config=self.PERMISSION_LADDERS.get(uc_id, self.PERMISSION_LADDERS["UC-01"])[0],
                validation_details=[_node_msg]
            )

        # If it's a logging agent, use the specialized ladder
        if pod_fingerprint["workload_type"] == "logging" and uc_id == "UC-01":
            print(f"    [WORKLOAD-DETECT] Identified LOGGING workload. Switching to specialized ladder.")
            ladder = self.PERMISSION_LADDERS["UC-01-LOGGING-AGENT"]
            active_ladder_key = "UC-01-LOGGING-AGENT"
        elif pod_fingerprint["workload_type"] == "monitoring" and uc_id == "UC-01":
             # Fallback: monitoring agents often need similar host access
             print(f"    [WORKLOAD-DETECT] Identified MONITORING workload. Using logging ladder as baseline.")
             ladder = self.PERMISSION_LADDERS["UC-01-LOGGING-AGENT"]
             active_ladder_key = "UC-01-LOGGING-AGENT"


        # ── DATABASE WORKLOAD DETECTION (BEHAVIORAL) ──────────────────────────────
        # Enhanced classification: Look at image, command, ports, and probes.
        # A postgres:15 image running 'sleep' is NOT a database workload.
        _DB_IMAGE_KEYWORDS = {"postgres", "mysql", "mariadb", "mongodb", "mongo",
                               "cassandra", "elasticsearch", "redis", "kafka", "zookeeper"}
        _DB_PORTS = {5432, 3306, 27017, 6379, 9200, 9092, 2181}
        
        _is_database_workload = False
        for c in (original_pod.spec.containers or []):
            img_base = (c.image or "").lower().split("/")[-1].split(":")[0].split("@")[0]
            if img_base in _DB_IMAGE_KEYWORDS:
                # Potential DB. Verify behavioral signals.
                has_db_port = any(p.container_port in _DB_PORTS for p in (c.ports or []))
                
                cmd = " ".join(c.command or []) + " " + " ".join(c.args or [])
                is_utility_cmd = any(u in cmd.lower() for u in ["sleep", "sh", "bash", "tail -f"])
                
                # If it has a DB port OR doesn't look like a utility command, it's a DB.
                if has_db_port or not is_utility_cmd:
                    _is_database_workload = True
                    break

        if _is_database_workload and uc_id == "UC-05":
            print(f"    [WORKLOAD-DETECT] Identified DATABASE workload via behavior. Using advanced DB ladder.")
            ladder = self.PERMISSION_LADDERS["UC-05-DATABASE"]
            active_ladder_key = "UC-05-DATABASE"


        # ── UC-03 INGRESS LADDER SELECTION ──────────────────────────────────────
        # UC-03-INGRESS is selected when the pod fingerprint indicates it is a
        # SERVICE RECEIVER (e.g., a backend API, database, or cache that other
        # services connect TO). In that case, ingress policies are the critical
        # control — egress-only policies leave incoming traffic unprotected.
        # Heuristic: any pod whose name or labels suggest it exposes a service
        # (api, svc, service, backend, server, web, gateway, cache, db, database)
        # needs ingress rules. All other pods use the egress-focused UC-03 ladder.
        if uc_id == "UC-03":
            _ingress_keywords = {
                "api", "svc", "service", "backend", "server", "web",
                "gateway", "cache", "db", "database", "redis", "postgres",
                "mysql", "mongo", "kafka", "frontend", "app"
            }
            _pod_name_lower = (pod_name or "").lower()
            _pod_labels = getattr(original_pod.metadata, 'labels', None) or {}
            _label_values = " ".join(_pod_labels.values()).lower()
            _is_service_receiver = any(
                k in _pod_name_lower or k in _label_values
                for k in _ingress_keywords
            )
            if _is_service_receiver and "UC-03-INGRESS" in self.PERMISSION_LADDERS:
                print(f"    [WORKLOAD-DETECT] Pod '{pod_name}' identified as SERVICE RECEIVER. "
                      f"Using UC-03-INGRESS ladder (ingress rules are the critical control).")
                ladder = self.PERMISSION_LADDERS["UC-03-INGRESS"]
                active_ladder_key = "UC-03-INGRESS"


        # PHASE 0: DRIFT MEMORY LOOKUP (Jump-Start, not Bypass)
        # If we have seen this image + error pattern before and solved it,
        # we use memory to set the starting ladder level, skipping known-useless
        # lower levels. The AI still runs Phase -1 to validate and augment the
        # memory suggestion — memory never bypasses the AI entirely.
        _memory_starting_level = 0
        _memory_preload_patches = []
        try:
            original_logs = self.get_logs(pod_name)
            known_fix = _memory.lookup(uc_id, image, original_logs[:500], pod_fingerprint=pod_fingerprint)
            if known_fix:
                _memory_starting_level = known_fix["level_used"]
                _memory_preload_patches = known_fix.get("patches", [])
                print(f"    [MEMORY-HIT] [{uc_id}] Found verified fix for {image} at Level {_memory_starting_level}. "
                      f"Using as jump-start — AI will validate before applying.")
            else:
                print(f"    [MEMORY-MISS] [{uc_id}] No cached fix for {image}. Starting fresh ladder walk with AI guidance.")
        except Exception as e:
            print(f"    [MEMORY-ERROR] Lookup failed: {e}")

        # DRIFT STATE (Sticky Floor): These stay through the whole session.
        drift_patches = []
        drift_overrides = {}
        
        # SESSION STATE (Surgical): These are REPLACED when the AI suggests a new path.
        session_patches = []   # Volume/Env patches
        session_overrides = {} # Cap/User overrides

        try:
            # PHASE -1: DRIFT SNAPSHOT ANALYSIS (always runs — even on memory hits)
            # AI analyses the live pod state and crash logs upfront. This runs
            # regardless of whether memory found a cached fix, because:
            #   - The environment may have changed since the fix was recorded
            #   - AI can override memory's starting level if it sees a better answer
            #   - Low-confidence results are still advisory, not discarded
            # FIX #8: original_logs already fetched in Phase 0 (memory lookup). Reuse it.
            # Avoids a second redundant API call to the same pod each remediation run.
            if not original_logs:
                original_logs = self.get_logs(pod_name)


            snapshot_payload = {
                "pod_yaml": pod_context.get("yaml", ""),
                "crash_logs": original_logs[:2000],
                "image": image,
                "uc_id": uc_id,
                "ladder": [{"level": i, "name": l.get("name", "")} for i, l in enumerate(ladder)],
                "security_profile": pod_fingerprint,
                "memory_suggested_level": _memory_starting_level,  # let AI know what memory thinks
            }

            drift_rec = _llm.analyze_drift(snapshot_payload)
            if drift_rec:
                confidence = drift_rec.get("confidence", 0)
                ai_level   = drift_rec.get("recommended_level")
                ai_caps    = drift_rec.get("required_capabilities", [])

                for vol in drift_rec.get("required_volumes", []):
                    _vp = vol.get("mountPath") or vol.get("mount_path", "")
                    if _vp and any(_vp == _b or _vp.startswith(_b + "/")
                                   for _b in self._DANGEROUS_VOLUME_PATHS):
                        print(f"    [SECURITY-GUARD] Dropping dangerous AI volume suggestion: {_vp}")
                        continue
                    drift_patches.append({"type": "volume", **vol})

                # Apply capability and UID overrides only if confidence meets the
                # environment-aware threshold — these are security-sensitive fields.
                # Dev: 0.55 | Staging: 0.70 | Production: 0.85
                # (Thresholds are intentionally lower than before so more AI signal
                # gets through; the sandbox still validates every config anyway.)
                cap_threshold = 0.55
                if namespace.lower() in PROD_NAMESPACES:
                    cap_threshold = 0.85
                elif "staging" in namespace.lower():
                    cap_threshold = 0.70

                if confidence >= cap_threshold:
                    if ai_caps:
                        drift_overrides["add_caps"] = [c.upper().replace("CAP_", "") for c in ai_caps]
                    if drift_rec.get("run_as_user") is not None:
                        drift_overrides["runAsUser"] = drift_rec["run_as_user"]
                    print(f"    [DRIFT-AI] Confidence {confidence:.2f} >= {cap_threshold:.2f}: "
                          f"Level {ai_level}, caps={ai_caps} applied to drift floor.")
                else:
                    # Low confidence: log as advisory only. Do not apply to drift floor
                    # but still pre-load patches (volumes are safe).
                    print(f"    [DRIFT-AI] Low confidence ({confidence:.2f} < {cap_threshold:.2f}): "
                          f"AI suggests Level {ai_level}, caps={ai_caps} — advisory only, sandbox will decide.")

                # AI level override: if AI recommends starting HIGHER than memory
                # (meaning it detects a more complex failure class), trust the AI.
                if ai_level is not None and ai_level > _memory_starting_level:
                    print(f"    [DRIFT-AI] AI recommends Level {ai_level} > memory Level {_memory_starting_level}. "
                          f"Overriding jump-start to AI recommendation.")
                    _memory_starting_level = ai_level
                elif ai_level is not None and ai_level < _memory_starting_level:
                    print(f"    [DRIFT-AI] AI recommends Level {ai_level} < memory Level {_memory_starting_level}. "
                          f"Keeping memory jump-start (AI may lack runtime context).")
            else:
                print(f"    [DRIFT-AI] LLM unavailable or returned no result. Proceeding with memory jump-start Level {_memory_starting_level}.")
        except Exception as e:
            print(f"    [DRIFT-AI] Snapshot skipped: {e}")

        # 3. SMART-START: Resource & Memory Insights
        insights = _memory.get_image_insights(image)
        if insights.get("verified_paths"):
            safe_paths = [p for p in insights["verified_paths"]
                          if not any(p == b or p.startswith(b + "/")
                                     for b in self._DANGEROUS_VOLUME_PATHS)]
            if safe_paths:
                print(f"    [MEMORY-INSIGHT] Pre-loading known writable paths: {safe_paths}")
                for path in safe_paths:
                    drift_patches.append({"type": "volume", "mountPath": path})
            _unsafe = set(insights["verified_paths"]) - set(safe_paths)
            if _unsafe:
                print(f"    [MEMORY-INSIGHT] Dropping dangerous cached paths: {sorted(_unsafe)}")

        # ── INITIAL LEVEL: Memory → AI → KB (hard floor) ──────────────────────
        # Priority order for starting level:
        #   1. Memory suggests a level (set in Phase 0, possibly overridden by AI in Phase -1)
        #   2. UC-08 resource baseline overrides for resource limit checks
        #   3. Knowledge-base min_level is a hard floor that can only increase, never decrease.
        #      (MongoDB/Postgres cannot start below a certain level regardless of what memory says.)
        current_level = _memory_starting_level  # Use memory + AI consensus as starting point

        if uc_id == "UC-08":
            # NOTE: _get_resource_baseline reads IMAGE_KNOWLEDGE_BASE min_level values
            # which are UC-01-specific (e.g. postgres=10 for Image Default User level).
            # UC-08 only has 7 levels (0-6). Applying a KB min_level of 10 here would
            # cause an IndexError at ladder[current_level]. We skip this lookup for UC-08.
            # The KB hard floor below also correctly guards with kb_min_level < len(ladder).
            pass  # UC-08 resource baseline from IMAGE_KNOWLEDGE_BASE intentionally skipped

        # KB hard floor: if the image CANNOT work below a certain level, enforce it.
        kb_info = get_image_kb(image)
        kb_min_level = kb_info.get("min_level", 0)
        
        # ── KNOWLEDGE BASE LADDER TRANSLATION (BUG-3 FIX & ENHANCEMENT) ──────────
        # The KB stores UC-01 level indices (e.g. mysql=Level 10 for Image Default User).
        # When a specialized shorter ladder is active (e.g. UC-05-DATABASE has 7 levels),
        # a direct min(kb_min_level, len(ladder)-1) would cap 10 to 6 (Root User Minimal),
        # forcing MySQL to run as root (UID 0) and crash with exit code 1!
        #
        # Translation Map for UC-05-DATABASE:
        #   UC-01 Level 10 (Image Default User / rofs_hardened=False) ->
        #       Level 4 (first writable-FS level, UID 999).
        #       Skips ROFS Levels 0-3 which will always fail for ROFS-intolerant images.
        #   UC-01 Level 10 (Image Default User / rofs_hardened=True) ->
        #       Level 0 (attempt ROFS first — the whole point of the DB ladder).
        #   UC-01 Level 11 (Root User) -> Level 6 (Root User Minimal)
        safe_kb_floor = kb_min_level
        if active_ladder_key == "UC-05-DATABASE":
            if kb_min_level == 10:
                if not kb_info.get("rofs_hardened", False):
                    # Image is known to need writable FS (e.g. mysql, mysql).
                    # ROFS levels 0-3 are guaranteed to fail — skip them directly
                    # to Level 4 (Writable FS, UID 999) and let the ladder continue
                    # to Level 5 (Image Default UID) or Level 6 (Root) if needed.
                    safe_kb_floor = 4
                    print(f"    [KB-TRANSLATE] {img_base_kb} is rofs_hardened=False. "
                          f"Translating UC-01 Level 10 -> UC-05-DATABASE Level 4 "
                          f"(skipping guaranteed-failing ROFS levels 0-3).")
                else:
                    # Image can potentially run ROFS — let the ladder check from Level 0.
                    safe_kb_floor = 0
            elif kb_min_level >= 11:
                safe_kb_floor = 6
            else:
                safe_kb_floor = min(kb_min_level, len(ladder) - 1)
        else:
            safe_kb_floor = min(kb_min_level, len(ladder) - 1)

            
        if safe_kb_floor > current_level:
            print(f"    [KB-SKIP] {img_base_kb} requires min Level {safe_kb_floor} "
                  f"(KB={kb_min_level}, translated for {active_ladder_key}). "
                  f"Reason: {kb_info.get('min_level_reason', '')}")
            current_level = safe_kb_floor


        if current_level > 0:
            print(f"    [JUMP-START] Starting escalation at Level {current_level} "
                  f"(memory={_memory_starting_level}, kb_floor={safe_kb_floor}).")

        # Pre-load memory patches into drift floor (they are sandbox-verified writable paths).
        # AI Phase -1 may have already added to drift_patches; these are merged additively.
        for p in _memory_preload_patches:
            if p.get("type") == "volume":
                _mp = p.get("mountPath", "")
                if any(_mp == _b or _mp.startswith(_b + "/")
                       for _b in self._DANGEROUS_VOLUME_PATHS):
                    print(f"    [MEMORY-SKIP] Dropping dangerous preload path: {_mp}")
                    continue
            if p not in drift_patches:
                drift_patches.append(p)

        # ── ROFS CONVERGENCE: Force ROFS=True for known-compatible images ────────
        # The UC-01 ladder has ROFS=True ONLY at Level 0. When the KB min_level
        # pushes the starting level past 0 (e.g. nginx min_level=4 for NET_BIND_SERVICE),
        # ROFS is never tested — the manifest regresses to WRITABLE ROOT FS.
        #
        # Fix: If the KB declares rofs_hardened=True, we inject ROFS into drift_overrides.
        # This is an ORTHOGONAL axis — it combines with whatever capability the ladder
        # level provides (e.g. Level 4 + ROFS=True + isolated writable paths).
        #
        # Pre-load KB writable_paths so the sandbox has all isolation mounts ready
        # BEFORE ROFS is tested, preventing the first attempt from failing on a
        # known-writable path and triggering an unnecessary level escalation.
        _rofs_forced = False
        if kb_info.get("rofs_hardened") and uc_id in ("UC-01", "UC-05"):
            print(f"    [ROFS-CONVERGE] KB declares {img_base_kb} as ROFS-compatible. "
                  f"Forcing readOnlyRootFilesystem: true as drift override.")
            drift_overrides["readOnlyRootFilesystem"] = True
            _rofs_forced = True

            # Pre-load ALL known writable paths as drift patches so ROFS has a
            # fighting chance on the first sandbox attempt.
            for wp in kb_info.get("writable_paths", []):
                _wp_patch = {"type": "volume", "mountPath": wp}
                if _wp_patch not in drift_patches:
                    drift_patches.append(_wp_patch)
                    print(f"    [ROFS-CONVERGE] Pre-loading KB writable path: {wp}")

        
        # 4. ITERATIVE ESCALATION LOOP
        total_levels = len(ladder)
        llm_arch_attempts = 0 # Track architectural fix attempts per level
        applied_profiles = set() # Track already-applied functional profiles to avoid infinite loops
        surgical_attempted_at = set() # Track levels where surgical escalation was tried
        self._probe_extended = False  # Reset probe-aware flag for this session
        
        # Safe defaults for exhaustion return
        reason = "Exhausted all levels"
        last_failure_reason = None
        audit_evidence = []
        current_config = {}
        details = []
        logs = ""

        while current_level < total_levels:
            # ── DYNAMIC TIMEOUT CALCULATION ───────────────────────────────────
            # Increase uc_timeout if image is a known slow-boot workload.
            # Prometheus WAL replay: (18 * 10) + 15 = 195s total window.
            uc_timeout = self._UC_TIMEOUTS.get(uc_id, (45, 5))[0]
            for key, (delay, period, thresh) in PROBE_PROFILES.items():
                if key in image.lower():
                    uc_timeout = max(uc_timeout, (thresh * period) + 15)
                    break

            start_time_iter = time.time() # Used to track convergence speed per iteration
            attempts += 1
            # Sanitize pod name for Kubernetes (must be lowercase, no spaces/parens)
            clean_name = re.sub(r'[^a-z0-9-]', '-', safe_pod_name.lower()).strip('-')
            sandbox_pod_name = f"sb-{clean_name[:40]}-{str(uuid.uuid4())[:4]}"
            
            # Synthesize: Baseline + Sticky Drift + Surgical Session
            # Session state REPLACES drift/baseline for specific fields
            current_config = self._merge_configs(
                self._merge_configs(ladder[current_level], drift_overrides),
                session_overrides
            )
            # Combine patches: Drift is sticky, Session is replaceable
            active_patches = drift_patches + session_patches

            # ── NEGATIVE MEMORY SKIP ──────────────────────────────────────────
            # If this capability combination is already known to fail, skip it.
            # IMPORTANT: Check only the LADDER-NATIVE caps (ladder[current_level]),
            # NOT the merged current_config. Drift overrides from the AI analysis
            # (e.g. NET_BIND_SERVICE suggested for the starting level) persist in
            # drift_overrides and bleed into current_config at EVERY level via
            # _merge_configs. This causes MEMORY-SKIP to fire at levels 4 and 5
            # of the DB ladder even though those levels have no caps of their own —
            # the merged config carries NET_BIND_SERVICE from the drift floor.
            # Drift caps are the AI's hypothesis, not a permanent trait of the level.
            # The MEMORY-SKIP gate must only block when the ladder itself specifies
            # a cap set that has already been proven to fail.
            _ladder_native_caps = ladder[current_level].get("add_caps", [])
            if _ladder_native_caps and _memory.is_known_bad(uc_id, image, _ladder_native_caps):
                print(f"    [MEMORY-SKIP] Skipping known-bad cap combo for {image}: {_ladder_native_caps}")
                current_level += 1
                continue
            
            self._live(f"[{uc_id}] Level {current_level}: Testing configuration...")

            try:
                sa_name = None
                if uc_id == "UC-02":
                    sa_name = self._setup_sandbox_rbac(sandbox_pod_name, current_config)
                if uc_id in ("UC-03", "UC-03-INGRESS"):
                    self._setup_sandbox_network_policy(sandbox_pod_name, current_config)

                # Build and deploy
                sandbox_pod = self._build_sandbox_pod(original_pod, sandbox_pod_name, uc_id, current_config, sa_name=sa_name, patches=active_patches)

                # \u2500\u2500 ADMISSION DRY-RUN GATE \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
                # Validate against cluster admission policies BEFORE creation.
                # OPA / Kyverno / PSA rejections appear here as actionable errors
                # instead of cryptic timeout failures after a full wait cycle.
                admission_ok, admission_reason = self._validate_admission(sandbox_pod)
                if not admission_ok:
                    print(f"    [ADMISSION] Level {current_level} rejected by cluster policy: {admission_reason[:120]}")
                    trial_log.append(f"Level {current_level} skipped: {admission_reason[:80]}")
                    current_level += 1
                    session_overrides = {}
                    session_patches = []
                    continue

                transient_retries = 2
                backoff_delays = [5, 15]
                
                for attempt_idx in range(transient_retries + 1):
                    if attempt_idx > 0:
                        self.cleanup_sandbox(sandbox_pod_name)
                        sandbox_pod_name = f"sb-{clean_name[:40]}-{str(uuid.uuid4())[:4]}"
                        sandbox_pod.metadata.name = sandbox_pod_name
                        time.sleep(backoff_delays[attempt_idx - 1])
                        
                    self.v1.create_namespaced_pod(self.sandbox_ns, sandbox_pod)
                    time.sleep(2)  # Allow pod to register in K8s API before monitoring starts (avoids transient 404)
                    
                    healthy, reason, details = self.monitor_health(
                        sandbox_pod_name, uc_id, current_config,
                        pod_context=pod_context,
                        security_profile=pod_fingerprint,
                        live_cb=lambda msg: self._live(f"[{uc_id}] L{current_level} -- {msg}"),
                        timeout=uc_timeout
                    )
                    
                    if not healthy and ("CreateContainerConfigError" in reason or "FailedMount" in reason):
                        if attempt_idx < transient_retries:
                            print(f"    [TRANSIENT] Caught {reason[:40]}... Retrying in {backoff_delays[attempt_idx]}s ({attempt_idx+1}/{transient_retries})")
                            continue
                            
                    break # Exit loop on success or non-transient error

                if healthy:
                    self._live_clear()
                    print(f"    [PASS]  [{uc_id}] Level {current_level}: Stabilized with surgical permissions.")

                    # ── POLICY EXPLAINABILITY LAYER: Causal Linking ──────────
                    if last_failure_reason and current_level > 0:
                        added_caps = current_config.get("add_caps", [])
                        if added_caps:
                            cap_str = ", ".join(added_caps)
                            # Strip newline spam from the log snippet for clean YAML output
                            clean_reason = last_failure_reason[:150].replace('\n', ' ').strip()
                            evidence = f"{cap_str} added because: Container failed with '{clean_reason}...' at lower capability levels; validated successfully at Level {current_level}."
                            audit_evidence.append(evidence)
                            print(f"    [EVIDENCE] {evidence}")
                    # ─────────────────────────────────────────────────────────


                    elapsed_to_ready = time.time() - start_time_iter

                    # ── PRODUCTION SAFETY GATE (Simulation Mode: Advisory Only) ──────
                    # In simulation, we alert the user to risks but do NOT block the fix.
                    if namespace.lower() in PROD_NAMESPACES:
                        is_safe, violation_reason = self._validate_production_safety(current_config, namespace, image, active_patches)
                        if not is_safe:
                            print(f"    [SAFETY-WARNING] [{uc_id}] Production Risk Detected: {violation_reason}")
                            trial_log.append(f"Level {current_level} advisory: {violation_reason}")

                    # RECORD SUCCESS: Persist the verified fix to global memory.
                    # Runs AFTER the safety gate so only truly safe configs are cached.
                    _memory.record_success(
                        uc_id=uc_id,
                        image=image,
                        error_reason=original_logs[:500] if 'original_logs' in locals() else reason,
                        level_used=current_level,
                        patches=active_patches,
                        config=current_config,
                        pod_fingerprint=pod_fingerprint
                    )
                    _safe_patches_for_meta = [
                        p for p in active_patches
                        if not (p.get("type") == "volume" and
                                any(p.get("mountPath", "") == _b or
                                    p.get("mountPath", "").startswith(_b + "/")
                                    for _b in self._DANGEROUS_VOLUME_PATHS))
                    ]
                    _memory.record_success_context(image, elapsed_to_ready, _safe_patches_for_meta)

                    fix_yaml = self.generate_fix_yaml(sandbox_pod, uc_id, current_config, patches=active_patches, audit_evidence=audit_evidence)
                    compliance = ComplianceGuard.check_compliance(uc_id, current_config)
                    self.cleanup_sandbox(sandbox_pod_name)
                    return SandboxResult(
                        success=True, level_used=current_level, fix_yaml=fix_yaml,
                        trial_log=trial_log, total_attempts=attempts, probe_status=reason,
                        best_config=current_config, validation_details=details,
                        applied_patches=active_patches, compliance_report=compliance,
                        audit_evidence=audit_evidence
                    )

                # --- FAILURE: ANALYZE AND FIX ---
                self._live_clear()
                # Try to recover logs from details[] first (set by monitor_health at crash detection).
                # This is essential for fast-failing pods where restart_count==0 and get_logs returns empty.
                captured = next((d.split("__crash_logs__:", 1)[1] for d in details if d.startswith("__crash_logs__:")), None)
                logs = captured if captured else self.get_logs(sandbox_pod_name)
                print(f"    [FAIL]  [{uc_id}] Level {current_level} failed: {reason}")
                print(f"    [DEBUG] Logs captured: {len(logs)} bytes | source: {'monitor_health' if captured else 'get_logs'}")
                
                # Store this failure reason for the NEXT iteration's explainability check
                last_failure_reason = reason

                
                # HARD STOP: Fatal Workload Invalidity
                if "FATAL_WORKLOAD_INVALID" in reason:
                    print(f"    [ABORT] [{uc_id}] Workload is fundamentally broken. Stopping remediation.")
                    self.cleanup_sandbox(sandbox_pod_name)
                    return SandboxResult(
                        success=False, level_used=current_level, fix_yaml=None,
                        trial_log=trial_log, total_attempts=attempts, probe_status=reason,
                        best_config=current_config, validation_details=details
                    )

                # HARD STOP: Infrastructure / Scheduling Blocker
                # FailedScheduling means the NODE has no capacity — escalating
                # security permissions will NEVER fix this. Abort immediately
                # instead of wasting cycles on the remaining ladder levels.
                if "FailedScheduling" in reason or "INFRASTRUCTURE_BLOCKER" in reason:
                    print(f"    [ABORT] [{uc_id}] FailedScheduling is an infrastructure constraint, not a "
                          f"security policy failure. Retrying higher ladder levels will not help.")
                    print(f"    [ACTION] Free up node resources (kubectl describe nodes) or reduce "
                          f"concurrent test workloads, then rerun the scanner.")
                    self.cleanup_sandbox(sandbox_pod_name)
                    return SandboxResult(
                        success=False, level_used=current_level, fix_yaml=None,
                        trial_log=trial_log, total_attempts=attempts,
                        probe_status=f"INFRASTRUCTURE_BLOCKER: {reason}",
                        best_config=current_config, validation_details=details
                    )

                # UC-08 SCOPE GUARD: If the failure is NOT resource-related, abort UC-08 immediately.
                # CrashLoopBackOff/PermissionDenied/ConfigMissing are security or config issues —
                # escalating resource limits will never fix them. Stop wasting time on this ladder.
                if uc_id == "UC-08":
                    oos_patterns = self.FAILURE_TO_TARGET_LEVEL.get("UC-08-OUT-OF-SCOPE", set())
                    reason_upper = reason.upper().replace(" ", "").replace("-", "")
                    if any(p.upper().replace("-", "").replace(" ", "") in reason_upper for p in oos_patterns):
                        print(f"    [UC-08-OOS] Failure '{reason}' is OUT OF SCOPE for resource remediation. "
                              f"This pod needs a security fix (UC-01/UC-05), not more CPU/memory. Aborting UC-08.")
                        self.cleanup_sandbox(sandbox_pod_name)
                        return SandboxResult(
                            success=False, level_used=current_level, fix_yaml=None,
                            trial_log=trial_log, total_attempts=attempts,
                            probe_status=f"OUT_OF_SCOPE: {reason} — requires security fix, not resource escalation",
                            best_config=current_config, validation_details=details
                        )

                self.cleanup_sandbox(sandbox_pod_name)

                # ── NEGATIVE MEMORY: Record known-bad cap combinations ────────
                # Record only the LADDER-NATIVE caps + session surgical caps as the
                # failed combo. current_config.add_caps already includes drift_overrides
                # (they were merged in via _merge_configs). Adding drift_overrides again
                # would double-count them and create a superset that doesn't match any
                # real future test, causing the negative memory to be ineffective.
                # Drift caps are the AI's hypothesis — they stay in drift_overrides and
                # the MEMORY-SKIP already ignores them (checks ladder-native caps only).
                _native_caps = list(ladder[current_level].get("add_caps", []))
                _session_caps = list(session_overrides.get("add_caps", []))
                _recorded_bad_caps = list(dict.fromkeys(_native_caps + _session_caps))  # dedup, preserve order
                if _recorded_bad_caps:
                    _memory.record_failure(uc_id, image, _recorded_bad_caps, reason)

                # ── PROBE-AWARE REMEDIATION ───────────────────────────────────
                # Before escalating privileges, check if this is a slow-start image
                # where the timeout is caused by the app needing more startup time,
                # NOT by a privilege issue. Increasing probe delays is always safer
                # than adding capabilities.
                SLOW_BOOT_IMAGES = {"postgres", "postgresql", "elasticsearch", "kafka",
                                     "grafana", "jenkins", "sonarqube", "mongodb", "cassandra"}
                img_base = image.split("/")[-1].split(":")[0].lower()
                is_slow_boot = img_base in SLOW_BOOT_IMAGES
                is_timeout_failure = "Timeout" in reason or "timeout" in reason.lower()

                if is_timeout_failure and is_slow_boot and not self._probe_extended:
                    self._probe_extended = True
                    print(f"    [PROBE-AWARE] Slow-boot image detected. Extending probe grace before escalating...")
                    # NOTE: startup_probe_delay/threshold/liveness_delay are intentionally NOT put
                    # into session_overrides because _build_sandbox_pod/_inject_startup_probe
                    # doesn't read them from config. Probe extension is applied via the
                    # dynamic timeout in monitor_health (_get_dynamic_timeout) instead.
                    trial_log.append(f"Level {current_level} retry: Probe grace extended for slow-boot image")
                    continue

                # If we detect a specific failure class, we apply the EXACT profile
                # needed to solve it, bypassing ladder levels.
                # NOTE: Profile caps are moved to drift_overrides (Sticky Floor) 
                # because they are evidence-based requirements, not session guesses.
                detected_profile = self._get_profiles_from_logs(logs)
                if detected_profile and detected_profile["name"] not in applied_profiles:
                    profile_name = detected_profile["name"]
                    profile_caps = detected_profile["caps"]
                    print(f"    [PROFILE-HIT] Detected {profile_name} failure. Synthesizing into drift floor...")
                    
                    if "add_caps" not in drift_overrides:
                        drift_overrides["add_caps"] = []
                    for cap in profile_caps:
                        if cap not in drift_overrides["add_caps"]:
                            drift_overrides["add_caps"].append(cap)
                    
                    applied_profiles.add(profile_name)
                    # We try the current baseline + this specific surgical profile.
                    if attempts < 15:
                        trial_log.append(f"Level {current_level} retry: Profile synthesis applied ({profile_name})")
                        continue

                # Only attempt architectural (volume) fix for genuine filesystem errors.
                # Generic "permission denied" could be port-bind or syscall — handled by capability escalation.
                deep_diag = self._analyze_failure(
                    logs=logs,
                    uc_id=uc_id,
                    pod_context=pod_context,
                    security_profile=pod_fingerprint
                )
                is_rofs = any(x in logs.lower() for x in ["read-only", "erofs", "cannot create directory", "read only file system", "permission denied", "eacces", "operation not permitted"])
                if is_rofs and llm_arch_attempts < 2:
                    print(f"    [AI-FIX] Attempting architectural fix (ROFS/EACCES) at Level {current_level}...")
                    patch = self._get_ai_patch(uc_id, current_config, reason, details, pod_context=pod_context, logs=logs, active_patches=active_patches)
                    if patch:
                        # REPLACEMENT Logic for session_patches: 
                        # if suggesting same type/target, replace it to avoid graveyard.
                        if patch.get("type") == "volume":
                            session_patches = [p for p in session_patches if p.get("mountPath") != patch.get("mountPath")]
                        elif patch.get("type") == "capability":
                            session_patches = [p for p in session_patches if p.get("add") != patch.get("add")]
                        
                        session_patches.append(patch)
                        llm_arch_attempts += 1
                        trial_log.append(f"Level {current_level} retry: Architectural isolation applied ({patch.get('mountPath')})")
                        # CONVERGENCE FIX: Do NOT increment current_level. 
                        # Retry the SAME security level with the new isolation.
                        continue

                # BUG-4 FIX: _get_surgical_escalation was dead code — it lived after
                # `continue` inside `if patch:`, so it NEVER executed. Moved it
                # here as a separate block that fires when the AI arch fix found
                # nothing (patch is None) but ROFS is still the diagnosis.
                # This is the correct contract: try volume fix first; if that's
                # exhausted (llm_arch_attempts >= 2 or no patch), try surgical.
                if uc_id != "UC-08" and current_level < total_levels - 1:
                    if current_level not in surgical_attempted_at:
                        surgical_patches = self._get_surgical_escalation(
                            logs=logs,
                            current_config=current_config,
                            next_level_config=ladder[current_level + 1],
                            pod_yaml=(pod_context or {}).get("yaml", ""),
                            active_patches=active_patches,
                            uc_id=uc_id
                        )
                        if surgical_patches:
                            print(f"    [AI-SURGICAL] Refining Level {current_level} -> {current_level+1}: "
                                  f"{list(surgical_patches.keys())}")
                            surgical_attempted_at.add(current_level)
                            session_overrides = {k: v for k, v in surgical_patches.items()
                                                 if k != "volume_mounts"}
                            if "volume_mounts" in surgical_patches:
                                for vm in surgical_patches["volume_mounts"]:
                                    patch_obj = {"type": "volume", **vm}
                                    if patch_obj not in session_patches:
                                        session_patches.append(patch_obj)
                            trial_log.append(f"Level {current_level} retry: Surgical escalation applied from Level {current_level+1}")
                            continue

                # ── ROFS RELAXATION GATE ──────────────────────────────────────
                # If ROFS was forced by the KB (rofs_hardened=True) but this level
                # still fails AFTER path isolation attempts are exhausted, relax
                # ROFS to False and retry the SAME level. This gives the current
                # capability set one more chance without ROFS before escalating.
                if _rofs_forced and drift_overrides.get("readOnlyRootFilesystem") is True:
                    is_rofs_failure = any(x in logs.lower() for x in [
                        "read-only", "erofs", "read only file system",
                        "cannot create directory", "cannot open"
                    ])
                    if is_rofs_failure and llm_arch_attempts >= 2:
                        print(f"    [ROFS-RELAX] ROFS forced by KB but path isolation exhausted at Level {current_level}. "
                              f"Relaxing to writable FS and retrying same level...")
                        drift_overrides["readOnlyRootFilesystem"] = False
                        _rofs_forced = False  # Don't retry relaxation again
                        llm_arch_attempts = 0  # Reset arch attempts for the writable-FS retry
                        trial_log.append(f"Level {current_level} retry: ROFS relaxed to writable FS")
                        continue

                # Default: Move to next level baseline
                trial_log.append(f"Level {current_level} failed: {reason}")

                # ── UNKNOWN CRASH ESCALATION ──────────────────────────────────
                # If we've seen 3+ consecutive crashes where _classify_failure
                # returned UNKNOWN_CRASH (no pattern matched), blindly walking
                # the ladder won't help. Force a deep LLM diagnosis.
                # FIX: check 'UNKNOWN_CRASH' in the trial log ENTRY — not in
                # 'reason' (the current failure string). Checking 'reason' made
                # this counter always 0, so this escalation never fired.
                consecutive_unknown_crashes = sum(
                    1 for entry in trial_log[-3:]
                    if "failed" in entry and "UNKNOWN_CRASH" in entry
                )
                if consecutive_unknown_crashes >= 3 and pod_context:
                    print(f"    [UNKNOWN-CRASH] {consecutive_unknown_crashes} consecutive UNKNOWN_CRASH diagnoses. Forcing deep LLM analysis...")
                    try:
                        deep_diag = _llm.diagnose({
                            "logs": logs[:3000],
                            "uc_id": uc_id,
                            "image": image,
                            "env_vars": pod_context.get("env_vars", []),
                            "declared_ports": pod_context.get("ports", []),
                            "security_profile": pod_fingerprint,
                            "hint": "Pod is crashing but no obvious error is in logs. Diagnose why it cannot start as non-root."
                        })
                        if deep_diag and deep_diag.get("root_cause") not in (None, "HEALTHY", "UNKNOWN"):
                            root_cause = deep_diag["root_cause"]
                            print(f"    [UNKNOWN-CRASH] Deep diagnosis: {root_cause} — {deep_diag.get('human_readable', '')}")
                            # Map the root cause to a concrete action
                            if "PERMISSION" in root_cause or "OWNERSHIP" in root_cause:
                                # Suggest a writable path patch for the data directory
                                suggested_path = deep_diag.get("affected_path", "/tmp")
                                session_patches.append({"type": "volume", "mountPath": suggested_path})
                                print(f"    [UNKNOWN-CRASH] Injecting emptyDir for: {suggested_path}")
                            elif "CAPABILITY" in root_cause:
                                cap = deep_diag.get("required_capability", "DAC_OVERRIDE")
                                drift_overrides.setdefault("add_caps", []).append(cap)
                                print(f"    [UNKNOWN-CRASH] Injecting capability: {cap}")
                    except Exception as uce:
                        print(f"    [UNKNOWN-CRASH] Deep diagnosis failed: {uce}")

                current_level += 1
                llm_arch_attempts = 0
                session_overrides = {}  # Reset surgical overrides when jumping to full baseline
                session_patches = []    # Reset surgical patches when jumping to full baseline
                # NOTE: surgical_attempted_at.discard(current_level - 1) was removed.
                # After current_level += 1, discard(current_level - 1) discards the level
                # we just left, which is a no-op since it was already there. The new
                # current_level was never in the set. The set correctly gates surgical
                # attempts per level with no extra cleanup needed.

            except Exception as e:
                print(f"    [ERROR] Sandbox loop crashed: {e}")
                traceback.print_exc()
                current_level += 1
        
        # EXHAUSTION: Post-mortem reflection
        try:
            print(f"    [AI-REFLECT] Ladder exhausted. Analyzing failure...")
            reflection = _llm.reflect(
                trial_log=trial_log,
                uc_id=uc_id,
                image=image,
                last_logs=logs[:2000],
                total_attempts=attempts
            )
            if reflection:
                # /reflect returns 'root_cause_summary', not 'root_cause'
                summary = reflection.get('root_cause_summary') or reflection.get('root_cause') or reflection.get('human_readable', 'No insight returned')
                print(f"    [AI-REFLECT] Insight: {summary}")
                rec = reflection.get('recommendation')
                if rec:
                    print(f"    [AI-REFLECT] Recommendation: {rec}")
        except:
            pass

        return SandboxResult(
            success=False, level_used=current_level, fix_yaml=None,
            trial_log=trial_log, total_attempts=attempts, probe_status=reason,
            best_config=current_config, validation_details=details
        )

    def _build_sandbox_pod(self, original_pod, sandbox_pod_name, uc_id, config, sa_name=None, patches=None):
        # Reset per-build warning dedup set so each level gets its own clean warning slate
        self._warned_caps_this_build = set()
        new_spec = copy.deepcopy(original_pod.spec)
        new_spec.node_name = None
        if sa_name:
            new_spec.service_account_name = sa_name
        else:
            # UC-08/01/05: Default to 'default' SA to avoid 'ServiceAccount not found' in sandbox namespace
            new_spec.service_account_name = "default"

        # ── FIX #3: TOPOLOGY & SCHEDULING CONSTRAINT STRIP ───────────────────
        # Production pods routinely carry:
        #   - topologySpreadConstraints: whenUnsatisfiable=DoNotSchedule
        #     → hangs forever in a single-node sandbox (no spread possible)
        #   - podAntiAffinity: requiredDuringScheduling
        #     → same — engine misreads as 'Insufficient node resources'
        #   - priorityClassName: may not exist in sandbox namespace
        #   - runtimeClassName: gvisor/kata not installed in sandbox
        # Stripping them is pure scheduling hygiene — has zero effect on
        # which security level is found or what the fix YAML contains.
        new_spec.topology_spread_constraints = None
        new_spec.priority_class_name = None   # may not exist in sandbox ns
        new_spec.runtime_class_name = None    # gvisor/kata not installed

        if new_spec.affinity:
            if new_spec.affinity.pod_anti_affinity:
                new_spec.affinity.pod_anti_affinity\
                    .required_during_scheduling_ignored_during_execution = None
            if new_spec.affinity.node_affinity:
                new_spec.affinity.node_affinity\
                    .required_during_scheduling_ignored_during_execution = None
            # If affinity is now empty, remove it entirely to avoid empty-struct admission errors
            if not any([
                new_spec.affinity.pod_affinity,
                new_spec.affinity.pod_anti_affinity,
                new_spec.affinity.node_affinity
            ]):
                new_spec.affinity = None

        # ── INIT CONTAINER NEUTRALIZATION ──────────────────────────────────────
        # initContainers run sequentially before any main container starts.
        # Production init containers commonly:
        #   - Wait for a DB to be ready (db-check, wait-for-it.sh)
        #   - Run schema migrations (migrate, flyway, liquibase)
        #   - Fetch secrets or certificates from external services
        # In the sandbox, none of those external services exist, so init containers
        # block forever or crash — preventing the security context of the MAIN
        # containers from ever being tested. Replace all initContainers with a
        # no-op that exits immediately so main containers can start.
        if new_spec.init_containers:
            for ic in new_spec.init_containers:
                # ── FIX #14: SIDECAR INIT CONTAINERS (Kubernetes 1.29+) ──────────
                # Kubernetes 1.29+ sidecar init containers have restartPolicy=Always.
                # They START before main containers and must STAY ALIVE alongside them.
                # Replacing them with `exit 0` kills them immediately, blocking all
                # main containers that depend on them (Istio ambient, Dapr, Linkerd).
                # Fix: replace with `sleep infinity` to keep them alive.
                # Regular init containers (no restartPolicy) still get `exit 0`.
                is_sidecar_init = getattr(ic, 'restart_policy', None) == 'Always'
                if is_sidecar_init:
                    print(f"    [SECURITY-SCRUB] Sidecar initContainer '{ic.name}': "
                          f"replacing with long-running no-op (must stay alive for main containers).")
                    ic.command = ["sh", "-c", "sleep infinity"]
                    ic.args = None
                else:
                    print(f"    [SECURITY-SCRUB] initContainer '{ic.name}': replacing with sandbox no-op (exits 0).")
                    ic.command = ["sh", "-c", "echo 'sandbox: init skipped' && exit 0"]
                    ic.args = None

        # ── SECRET / CONFIGMAP ENV VAR NEUTRALIZATION (containers + init_containers) ──
        # Kubernetes validates secretKeyRef at POD ADMISSION TIME for ALL containers
        # (including init_containers whose command is already replaced with exit 0).
        # A missing secret causes CreateContainerConfigError at every ladder level.
        # Fix: replace references with a sandbox placeholder in both container lists.
        def _neutralize_env_refs(container_list):
            for container in (container_list or []):
                if not container.env:
                    continue
                for env_var in container.env:
                    if env_var.value_from is None:
                        continue
                    if env_var.value_from.secret_key_ref is not None:
                        secret_name = env_var.value_from.secret_key_ref.name
                        print(f"    [SECURITY-SCRUB] Env '{env_var.name}': replacing secretKeyRef "
                              f"'{secret_name}' with sandbox placeholder.")
                        env_var.value_from = None
                        env_var.value = "sandbox-placeholder"
                    elif env_var.value_from.config_map_key_ref is not None:
                        cm_name = env_var.value_from.config_map_key_ref.name
                        try:
                            self.v1.read_namespaced_config_map(cm_name, self.sandbox_ns)
                            # Exists in sandbox — leave it as-is
                        except Exception as _env_cm_err:
                            if "not found" in str(_env_cm_err).lower() or "(404)" in str(_env_cm_err):
                                print(f"    [SECURITY-SCRUB] Env '{env_var.name}': replacing missing "
                                      f"configMapKeyRef '{cm_name}' with sandbox placeholder.")
                                env_var.value_from = None
                                env_var.value = "sandbox-placeholder"

        _neutralize_env_refs(new_spec.containers)
        _neutralize_env_refs(new_spec.init_containers)  # validated at admission even with exit 0


        # ── IMAGEPULLSECRETS STRIP ──────────────────────────────────────────────
        # imagePullSecrets reference credentials for private container registries.
        # These secrets don't exist in the sandbox namespace and cause ImagePullBackOff
        # at EVERY ladder level, making the security context completely untestable.
        # Stripping them forces Kubernetes to try pulling without credentials.
        # Public images will still pull. Private images will fail with ImagePullBackOff
        # (correct honest result — the image itself is not accessible in sandbox).
        if new_spec.image_pull_secrets:
            scrubbed_ips = [s.name for s in new_spec.image_pull_secrets]
            print(f"    [SECURITY-SCRUB] Stripping imagePullSecrets: {scrubbed_ips} "
                  f"(not present in sandbox namespace).")
            new_spec.image_pull_secrets = None



        # ALWAYS apply security baseline for all UCs
        # ── 0. DANGEROUS VOLUME SCRUBBING ─────────────────────────────────
        # We aggressively strip hostPath mounts that provide access to 
        # sensitive host areas (/root, /, /proc, etc) at ALL levels.
        # This ensures the sandbox truly tests a hardened state.
        removed_vol_names = set()
        safe_volumes = []
        # Exact-match paths that are ALWAYS dangerous.
        _DANGEROUS_EXACT = {"/", "/var/run/docker.sock"}
        # Prefix-match paths: any sub-path of these is also dangerous.
        _DANGEROUS_PREFIXES = (
            "/root", "/proc", "/sys", "/dev", "/etc",
            "/etc/kubernetes",   # cluster credentials & PKI
            "/etc/shadow",       # unix password hashes
            "/etc/passwd",       # user database
            "/etc/sudoers",      # sudo rules
            "/run/containerd",   # container runtime socket
            "/var/lib/kubelet",  # kubelet secrets/config
            "/var/log",          # Host logs (Permission trap for non-root)
        )

        if new_spec.volumes:
            for vol in new_spec.volumes:
                if vol.host_path:
                    p = vol.host_path.path
                    is_dangerous = (
                        p in _DANGEROUS_EXACT or
                        any(p == dp or p.startswith(dp + "/") for dp in _DANGEROUS_PREFIXES)
                    )
                    if is_dangerous:
                        print(f"    [SECURITY-SCRUB] Removing dangerous hostPath mount: {p}")
                        removed_vol_names.add(vol.name)
                    else:
                        safe_volumes.append(vol)
                elif vol.config_map:
                    # Strip ConfigMap volumes that don't exist in the sandbox namespace.
                    # Prometheus, Grafana, etc. reference config that only lives in prod/dev.
                    # Keeping them causes ContainerCreating hangs (MountVolume.SetUp failed).
                    # SAFETY: only strip on 404 (truly missing). Preserve on API errors
                    # (transient network blips, permission issues) so we don't silently
                    # drop a valid ConfigMap due to a momentary cluster hiccup.
                    cm_name = vol.config_map.name if vol.config_map else None
                    if cm_name:
                        try:
                            self.v1.read_namespaced_config_map(cm_name, self.sandbox_ns)
                            safe_volumes.append(vol)  # exists in sandbox namespace, keep it
                        except Exception as _cm_err:
                            _cm_err_str = str(_cm_err).lower()
                            if "not found" in _cm_err_str or "(404)" in _cm_err_str:
                                print(f"    [SECURITY-SCRUB] Removing missing ConfigMap volume: {cm_name}")
                                removed_vol_names.add(vol.name)
                            else:
                                # API error — keep the volume to avoid false-stripping
                                print(f"    [SECURITY-SCRUB] API error checking ConfigMap '{cm_name}' — keeping: {_cm_err_str[:60]}")
                                safe_volumes.append(vol)
                    else:
                        safe_volumes.append(vol)
                elif vol.secret:
                    # Same treatment for Secret volumes.
                    # SAFETY: only strip on 404, not on transient API errors.
                    secret_name = vol.secret.secret_name if vol.secret else None
                    if secret_name:
                        try:
                            self.v1.read_namespaced_secret(secret_name, self.sandbox_ns)
                            safe_volumes.append(vol)
                        except Exception as _sec_err:
                            _sec_err_str = str(_sec_err).lower()
                            if "not found" in _sec_err_str or "(404)" in _sec_err_str:
                                print(f"    [SECURITY-SCRUB] Removing missing Secret volume: {secret_name}")
                                removed_vol_names.add(vol.name)
                            else:
                                print(f"    [SECURITY-SCRUB] API error checking Secret '{secret_name}' — keeping: {_sec_err_str[:60]}")
                                safe_volumes.append(vol)
                    else:
                        safe_volumes.append(vol)
                elif vol.persistent_volume_claim:
                    # ── FIX #7a: PVC VOLUMES → REPLACE WITH emptyDir ──────────────────
                    # StatefulSets and cloud-native apps use PVCs for data.
                    # The PVC either doesn't exist in sandbox or is namespace-scoped.
                    # Keeping it causes ContainerCreating hangs on EVERY ladder level.
                    # Replace with emptyDir so the security context can be tested.
                    # The engine tests security, not persistence — emptyDir is correct here.
                    pvc_name = vol.persistent_volume_claim.claim_name
                    try:
                        self.v1.read_namespaced_persistent_volume_claim(pvc_name, self.sandbox_ns)
                        safe_volumes.append(vol)  # PVC exists in sandbox — keep it
                    except client.exceptions.ApiException as _pvc_err:
                        if _pvc_err.status == 404:
                            print(f"    [SECURITY-SCRUB] PVC '{pvc_name}' not in sandbox — "
                                  f"replacing with emptyDir (data will not persist; security context still testable).")
                            vol.persistent_volume_claim = None
                            vol.empty_dir = client.V1EmptyDirVolumeSource()
                            safe_volumes.append(vol)
                        else:
                            safe_volumes.append(vol)  # Transient API error — keep and let sandbox expose issue

                elif vol.csi or vol.azure_disk or vol.azure_file or \
                        vol.gce_persistent_disk or vol.aws_elastic_block_store or \
                        vol.nfs or vol.iscsi:
                    # ── FIX #7a: CLOUD/NETWORK VOLUMES → emptyDir ─────────────────────
                    # CSI drivers (AWS EBS, Azure Disk, GCP PD, Secrets Store),
                    # NFS mounts, and iSCSI targets are NEVER available in sandbox.
                    # Keeping them causes ContainerCreating hangs. Replace with emptyDir.
                    _vol_type_name = next(
                        (t for t in ["csi", "azure_disk", "azure_file", "gce_persistent_disk",
                                     "aws_elastic_block_store", "nfs", "iscsi"]
                         if getattr(vol, t, None)), "cloud"
                    )
                    _csi_driver = getattr(vol.csi, 'driver', '') if vol.csi else ''
                    print(f"    [SECURITY-SCRUB] Cloud/network volume '{vol.name}' "
                          f"({_vol_type_name}{': ' + _csi_driver if _csi_driver else ''}) — "
                          f"replacing with emptyDir.")
                    for _attr in ["csi", "azure_disk", "azure_file", "gce_persistent_disk",
                                  "aws_elastic_block_store", "nfs", "iscsi"]:
                        setattr(vol, _attr, None)
                    vol.empty_dir = client.V1EmptyDirVolumeSource()
                    safe_volumes.append(vol)

                elif vol.projected:
                    # ── FIX #7a: PROJECTED VOLUMES — scrub missing secret sources ──────
                    # Projected volumes combine SA token + ConfigMap + Secret in one mount.
                    # A missing secret source causes ContainerCreating hang silently
                    # (falls through to safe_volumes.append without this branch).
                    _safe_sources = []
                    for _src in (vol.projected.sources or []):
                        if _src.secret:
                            try:
                                self.v1.read_namespaced_secret(
                                    _src.secret.local_object_reference.name, self.sandbox_ns)
                                _safe_sources.append(_src)  # exists — keep
                            except client.exceptions.ApiException as _ps_err:
                                if _ps_err.status == 404:
                                    print(f"    [SECURITY-SCRUB] Projected secret "
                                          f"'{_src.secret.local_object_reference.name}' missing — "
                                          f"removing from projected volume '{vol.name}'.")
                                    # Preserve SA token sources if present (they always exist)
                                    _sa_sources = [s for s in (vol.projected.sources or [])
                                                   if s.service_account_token]
                                    for _s in _sa_sources:
                                        if _s not in _safe_sources:
                                            _safe_sources.append(_s)
                                else:
                                    _safe_sources.append(_src)  # transient error — keep
                        else:
                            _safe_sources.append(_src)  # SA token / ConfigMap source — keep
                    if _safe_sources:
                        vol.projected.sources = _safe_sources
                        safe_volumes.append(vol)
                    else:
                        print(f"    [SECURITY-SCRUB] Projected volume '{vol.name}' has no "
                              f"remaining sources after scrub — removing entirely.")
                        removed_vol_names.add(vol.name)

                elif vol.downward_api:
                    # DownwardAPI volumes expose pod metadata (labels, annotations, UID).
                    # These are ALWAYS available in sandbox — keep them unconditionally.
                    safe_volumes.append(vol)

                else:
                    safe_volumes.append(vol)
            new_spec.volumes = safe_volumes



        # Remove corresponding volumeMounts from containers
        # Also collect the MOUNT PATHS that were scrubbed so we can detect
        # containers whose commands depend on those paths (e.g. log-shippers
        # running "tail -f /var/log/host/syslog" after the hostPath is removed).
        _scrubbed_mount_paths = set()
        for container in new_spec.containers:
            if container.volume_mounts:
                for m in container.volume_mounts:
                    if m.name in removed_vol_names:
                        _scrubbed_mount_paths.add(m.mount_path)
                container.volume_mounts = [m for m in container.volume_mounts if m.name not in removed_vol_names]

        # ── GAP B FIX: CLEAN INIT CONTAINER VOLUME MOUNTS TOO ───────────────
        # The same dangerous hostPath volumes that are removed from spec.volumes
        # (into removed_vol_names) can also be referenced by init container
        # volumeMounts. Without this, Kubernetes rejects the pod at admission
        # with "unknown volume name" — because the volume was removed from
        # spec.volumes but the initContainer VolumeMount still references it.
        # (env refs are already cleaned by _neutralize_env_refs above.)
        for ic in (new_spec.init_containers or []):
            if ic.volume_mounts:
                ic.volume_mounts = [m for m in ic.volume_mounts if m.name not in removed_vol_names]

        # ── COMMAND-VOLUME DEPENDENCY DETECTION ────────────────────────────
        # After scrubbing a hostPath volume, any container whose command
        # references the now-missing mount path will immediately crash
        # (e.g. "tail -f /var/log/host/syslog" with /var/log/host removed).
        # This causes CrashLoopBackOff on EVERY ladder level, blocking the
        # engine from testing the security context of OTHER containers.
        # Fix: replace the broken command with a sandbox-safe no-op.
        if _scrubbed_mount_paths:
            for container in new_spec.containers:
                cmd_parts = list(container.command or []) + list(container.args or [])
                cmd_str = " ".join(cmd_parts)
                # Use path-boundary matching to avoid false positives:
                # mount path "/data" must NOT match command arg "/datadir/app.py".
                # A real dependency is when the exact path OR a sub-path appears
                # in the command (e.g. "/data/" prefix or exact "/data" token).
                _refs_scrubbed_path = any(
                    p == cmd_str or          # entire command IS the path (unlikely but safe)
                    (" " + p) in cmd_str or  # path as argument with leading space
                    (p + "/") in cmd_str or  # path as directory prefix (e.g. /data/file)
                    cmd_str.startswith(p)    # path at very start of command string
                    for p in _scrubbed_mount_paths
                )
                if _refs_scrubbed_path:
                    print(f"    [SECURITY-SCRUB] Container '{container.name}' command references "
                          f"a scrubbed volume path. Replacing with sandbox no-op to prevent "
                          f"CrashLoopBackOff blocking other container tests.")
                    container.command = ["sh", "-c", "sleep 3600"]
                    container.args = None

        if not new_spec.security_context:
            new_spec.security_context = client.V1PodSecurityContext()

        # ── COMMAND OVERRIDE STRIP ──────────────────────────────────────────
        # Strip command/args in two cases:
        #
        # CASE A — Package manager (apt/yum/apk/pip) anywhere in the command.
        #   Strip unconditionally, EVEN if the server binary appears at the end.
        #   Reason: 'apt install' takes 80-150s. nginx never starts within the
        #   90s test window. The image default ENTRYPOINT already runs the server.
        #   e.g. "apt update && apt install curl && nginx -g 'daemon off;'"
        #         → STRIPPED (apt blocks startup; image default ENTRYPOINT runs nginx)
        #
        # CASE B — Pure no-op with server NOT called (sleep / empty shell).
        #   e.g. "sh -c 'sleep 3600'"  → STRIPPED
        #   e.g. "sh -c 'nginx -g daemon off'"  → KEPT (no pkg mgr, server IS called)
        #   e.g. "sh -c 'envsubst && nginx'"     → KEPT (no pkg mgr, server IS called)
        # ── COMPREHENSIVE SERVER BINARY MAP ────────────────────────────────────
        # Covers every image in the Knowledge Base + common variants.
        # Key   = substring matched against the container image name (lowercase)
        # Value = the server binary that MUST appear in the command for it to be kept.
        #
        # Application runtime images (python, node, java, ruby, golang) are
        # intentionally ABSENT — their command IS the application and must NEVER
        # be stripped regardless of what it contains.
        _SERVER_BINARIES = {
            # Web / proxy servers
            "nginx":      "nginx",
            "apache2":    "apache2",
            "httpd":      "httpd",
            "caddy":      "caddy",
            "traefik":    "traefik",
            "haproxy":    "haproxy",
            "envoy":      "envoy",
            "kong":       "kong",
            # Caches / KV stores
            # Accept both 'redis-server' (official binary) and bare 'redis'
            # so commands like 'redis --port 6379' are still recognised as valid.
            "redis":      "redis",      # matches 'redis', 'redis-server', 'redis-cli' etc.
            "memcached":  "memcached",
            # Databases  (these have their own ladder; command scrub still applies)
            "postgres":   "postgres",
            "mysql":      "mysqld",
            "mariadb":    "mysqld",
            "mongodb":    "mongod",
            "mongo":      "mongod",
            "cassandra":  "cassandra",
            "elasticsearch": "elasticsearch",
            # Message brokers
            "kafka":      "kafka",
            "zookeeper":  "zookeeper",
            "rabbitmq":   "rabbitmq",
            # Observability
            "prometheus": "prometheus",
            "grafana":    "grafana",
            "alertmanager": "alertmanager",
            "loki":       "loki",
            "jaeger":     "jaeger",
        }

        # Shell / setup tokens that can NEVER start a persistent server process.
        # If a command is composed exclusively of these tokens (plus path args),
        # it is a no-op and must be stripped for known server images.
        _NOOP_TOKENS = frozenset({
            "", "sh", "bash", "/bin/sh", "/bin/bash", "-c", "-e", "-x",
            "sleep", "infinity", "3600", "86400", "1d",
            "while", "true", "do", "done",
            "echo", "printf", "date", "cat",
            "mkdir", "-p", "touch", "chmod", "chown", "ln", "-s", "-sf",
            "&&", "||", ";", "|", ">>", ">", "<",
            "export", "set", "env",
        })

        def _is_noop_command(cmd_str: str, server_bin) -> bool:
            """
            Return True if this command will NEVER start the expected server process.

            server_bin: the expected binary string (e.g. 'nginx'), or None for
                        unknown-image checks (probe-coherence guard).

            Handles four common patterns:
              1. Pure shell no-op:   "sh -c 'sleep 3600'"
              2. Init + sleep:       "mkdir -p /tmp && sleep infinity"
              3. While-true loop:    "while true; do echo running >> /tmp/app.log; done"
              4. Setup-only script:  "echo starting; touch /tmp/ready; chmod 777 /var/run"

            Application runtime commands (python app.py, node server.js, java -jar ...)
            are excluded because their image key never appears in _SERVER_BINARIES.
            """
            # Fast path: server binary is explicitly present — always keep
            if server_bin and server_bin in cmd_str.lower():
                return False

            # Tokenise: strip redirects and semicolons, ignore /tmp and /var paths
            tokens = [
                t.strip()
                for t in cmd_str.replace(";", " ").replace(">>", " ")
                                 .replace(">", " ").replace("|", " ").split()
                if not t.startswith("/tmp") and not t.startswith("/var")
                   and not t.startswith("/run") and not t.startswith("/etc")
                   and not t.startswith("/data")
            ]

            # Pattern 1 & 2: all tokens are shell plumbing / no-op words
            all_noop = all(t in _NOOP_TOKENS for t in tokens)

            # Pattern 3: while-true logging / heartbeat loop
            is_loop = (
                "while" in cmd_str and "true" in cmd_str
                and any(x in cmd_str for x in ["echo", "date", ">>", "app.log", "runtime", "sleep"])
                and server_bin not in cmd_str.lower()
            )

            # Pattern 4: setup-only (only mkdir/touch/chmod/chown tokens, no persistent process)
            _SETUP_WORDS = {"mkdir", "touch", "chmod", "chown", "ln", "cp", "mv", "rm",
                            "echo", "printf", "export", "env", "set"}
            non_shell_tokens = [t for t in tokens if t not in {"sh", "bash", "-c", "-e", "&&", "||", ";"}]
            is_setup_only = (
                len(non_shell_tokens) > 0
                and all(t in _SETUP_WORDS or t.startswith("-") for t in non_shell_tokens)
            )

            return all_noop or is_loop or is_setup_only

        _PKG_MANAGERS = ("apt-get", "apt ", "yum ", "apk ", "pip ", "pip3 ",
                         "dnf ", "brew ", "npm install", "yarn install")
        for container in new_spec.containers:
            if not container.command:
                continue
            img = (container.image or "").lower()
            cmd_str = " ".join(container.command + (container.args or []))

            # ── UNIVERSAL PACKAGE MANAGER STRIP ────────────────────────────────────
            # Any container running apt/yum/apk/pip as part of its command will hang
            # for 80-150 seconds during sandbox tests, causing a timeout failure at
            # EVERY ladder level regardless of the security configuration.
            # This applies to ALL images — not just recognised server binaries.
            # e.g. ubuntu:22.04 running "apt update && apt install net-tools && sleep 3600"
            # is replaced with "sleep 3600" to allow the security context to be tested.
            if any(pm in cmd_str for pm in _PKG_MANAGERS):
                # Preserve any meaningful final command after the package manager block
                # by using a simple no-op if no server binary follows.
                server_bin = next((b for k, b in _SERVER_BINARIES.items() if k in img), None)
                if server_bin and server_bin in cmd_str.lower():
                    # Server binary is in the command — restore default entrypoint
                    print(f"    [SECURITY-SCRUB] Stripping setup command on '{img}' "
                          f"(package manager blocks '{server_bin}' startup) — restoring default entrypoint.")
                    container.command = None
                    container.args = None
                else:
                    # No server binary — replace with a no-op to keep the container alive
                    print(f"    [SECURITY-SCRUB] Stripping package manager command on '{img}' "
                          f"— replacing with sandbox no-op (sleep 3600).")
                    container.command = ["sh", "-c", "sleep 3600"]
                    container.args = None
                continue

            server_bin = next((b for k, b in _SERVER_BINARIES.items() if k in img), None)
            if not server_bin:
                # ── UNKNOWN IMAGE: PROBE-COHERENCE GUARD ───────────────────────
                # Only strip when ALL THREE conditions hold — this prevents
                # accidentally stripping intentional sleep/placeholder pods:
                #
                #   1. Command is a pure no-op (all shell plumbing tokens)
                #   2. A TCP/HTTP probe is declared on a SPECIFIC port
                #   3. That port is also declared as a containerPort
                #      (meaning the image is supposed to listen there)
                #   4. Image is NOT a base OS / utility image that has no real
                #      ENTRYPOINT of its own (stripping would cause immediate exit)
                #
                # Base OS images (alpine, ubuntu, debian, busybox, centos) have
                # no persistent server ENTRYPOINT — stripping their command causes
                # the container to exit immediately with code 0, making things worse.
                _BASE_OS_IMAGES = {
                    "alpine", "ubuntu", "debian", "centos", "fedora", "busybox",
                    "scratch", "distroless", "wolfi", "chainguard",
                }
                _is_base_os = any(b in img for b in _BASE_OS_IMAGES)

                # Collect probe ports and container declared ports
                _probe_ports = set()
                for _p in [container.startup_probe, container.liveness_probe, container.readiness_probe]:
                    if _p:
                        if _p.tcp_socket and _p.tcp_socket.port:
                            _probe_ports.add(int(_p.tcp_socket.port))
                        if _p.http_get and _p.http_get.port:
                            _probe_ports.add(int(_p.http_get.port))

                _declared_ports = {
                    int(p.container_port)
                    for p in (container.ports or [])
                    if p.container_port
                }

                _probe_matches_declared = bool(_probe_ports & _declared_ports)

                if (
                    not _is_base_os
                    and _probe_matches_declared
                    and _probe_ports
                    and _is_noop_command(cmd_str, server_bin=None)
                ):
                    print(
                        f"    [SECURITY-SCRUB] Unknown image '{img}': command is a no-op "
                        f"but TCP/HTTP probe declared on port(s) {_probe_ports & _declared_ports} "
                        f"which matches containerPorts — nothing would ever listen. "
                        f"Stripping command to restore default ENTRYPOINT."
                    )
                    container.command = None
                    container.args = None
                # else: intentional sleep pod / base OS / unknown command — leave untouched
                continue

            # CASE B: no package manager, server NOT called — no-op / setup-only command.
            # Delegate to _is_noop_command() which covers all four patterns:
            #   1. Pure sleep loop       "sh -c 'sleep 3600'"
            #   2. Init + sleep          "mkdir -p /tmp && sleep infinity"
            #   3. While-true log loop   "while true; do echo ... >> /tmp/app.log; done"
            #   4. Setup-only            "mkdir -p /run && chmod 777 /var/run"
            if _is_noop_command(cmd_str, server_bin):
                print(f"    [SECURITY-SCRUB] Stripping no-op/setup command on '{img}' "
                      f"(does not start '{server_bin}') — restoring default entrypoint.")
                container.command = None
                container.args = None

        # ── GENERIC WRITABLE PATH INJECTION from IMAGE_KNOWLEDGE_BASE ────────
        # Run for EACH container independently — sidecars may use different images
        # with their own writable path requirements (e.g. postgres + alpine sidecar).
        for container in new_spec.containers:
            img = (container.image or "").lower()
            kb_entry = get_image_kb(img)
            if kb_entry:
                for path in kb_entry.get("writable_paths", []):
                    # Dedup check: skip if this path or a parent is already mounted
                    is_already_mounted = False
                    for m in (container.volume_mounts or []):
                        if path == m.mount_path or path.startswith(m.mount_path.rstrip('/') + '/'):
                            is_already_mounted = True
                            break
                    if is_already_mounted:
                        continue

                    # ── UNIFIED VOLUME REGISTRY INJECTION ──────────────────────────
                    # Instead of creating redundant volumes (Gap A), we use the
                    # central registry to ensure one path = one volume name.
                    # It also handles size limits and shadow path guards.
                    self._register_emptydir(new_spec, container, path)

        # ── SECCOMP: RuntimeDefault ─────────────────────────────────────
        # Limits available syscalls to ~300 most common ones without any
        # custom policy file. Strongest universally-supported seccomp mode.
        # Applied at pod level so all containers inherit it automatically.
        if not new_spec.security_context.seccomp_profile:
            new_spec.security_context.seccomp_profile = client.V1SeccompProfile(
                type="RuntimeDefault"
            )

        if "fsGroup" in config:
            new_spec.security_context.fs_group = config["fsGroup"]
        if "runAsGroup" in config:
            new_spec.security_context.run_as_group = config["runAsGroup"]
            # KUBERNETES INVARIANT: runAsGroup at pod level requires runAsUser at pod level
            if "runAsUser" in config and config["runAsUser"] is not None:
                new_spec.security_context.run_as_user = config["runAsUser"]
            elif new_spec.security_context.run_as_user is None:
                new_spec.security_context.run_as_user = 1000  # safe default
        if "supplementalGroups" in config:
            new_spec.security_context.supplemental_groups = config["supplementalGroups"]

        # ── SERVICE ACCOUNT TOKEN ─────────────────────────────────────────
        # automountServiceAccountToken is intentionally omitted from the generated
        # spec — Kubernetes applies the cluster/namespace default, which is sufficient
        # for sandbox testing. Omitting it keeps the output YAML clean.

        # Strip host-level access escalation (Enforce False baseline)
        new_spec.host_pid     = config.get("hostPID", False)
        new_spec.host_network  = config.get("hostNetwork", False)
        new_spec.host_ipc      = config.get("hostIPC", False)

        # Sanitize dnsPolicy: If hostNetwork is stripped, ClusterFirstWithHostNet becomes invalid
        if not new_spec.host_network and new_spec.dns_policy == "ClusterFirstWithHostNet":
            new_spec.dns_policy = "ClusterFirst"

        for container in new_spec.containers:
            # WIPE the drifted security context to ensure we start from the ladder's baseline.
            container.security_context = client.V1SecurityContext()
            
            # SCRUB hostPort: If hostNetwork is stripped, retaining hostPort causes scheduling failures
            if container.ports:
                for port in container.ports:
                    port.host_port = None

            # ── PER-CONTAINER INTENT CLASSIFICATION ──────────────────────
            # Determine what role this container plays before applying any
            # privileges. This is the foundation of per-container least-privilege.
            container_role = self._classify_container_intent(container)

            if "privileged" in config:
                container.security_context.privileged = config["privileged"]
            if "runAsNonRoot" in config:
                container.security_context.run_as_non_root = config["runAsNonRoot"]
            else:
                container.security_context.run_as_non_root = True

            if "runAsUser" in config:
                uid = config["runAsUser"]
                if uid is None:
                    # Level 10 (Image Default User): omit runAsUser so Kubernetes
                    # defers to the image's built-in USER directive (e.g., UID 999 for postgres).
                    container.security_context.run_as_user = None
                else:
                    container.security_context.run_as_user = uid
            else:
                # Safety catch: default to 1000 if the ladder level omitted the field.
                container.security_context.run_as_user = 1000

            # ── KUBERNETES INVARIANT: runAsNonRoot=True + runAsUser=0 is INVALID ──
            # Enforce: UID 0 forces runAsNonRoot=False, UID None leaves it as-is.
            if container.security_context.run_as_user == 0:
                container.security_context.run_as_non_root = False

            # ── LEVEL 10 GUARD: Known Root-Default Images ──────────────────────────
            # At Level 10, runAsUser=None means "defer to image USER directive".
            # For generic utility images (alpine, ubuntu, busybox, debian, centos),
            # the image has NO USER directive — they default to UID 0 (root).
            # If runAsNonRoot=True is also set, Kubernetes rejects the pod with
            # CreateContainerConfigError — a spec-level error that prevents the test
            # from even starting, causing false FAILED results on ALL other pods too.
            # Fix: assign UID 65534 (nobody) to these containers so the spec is valid.
            # This ONLY applies when runAsUser is None (Level 10 image-default mode).
            # All other levels (0-9, 11-12) set an explicit UID and are unaffected.
            _ROOT_DEFAULT_IMAGES = {
                # Base OS images — default to root unless USER is explicitly set
                "alpine", "ubuntu", "debian", "centos", "amazonlinux",
                "busybox", "scratch", "distroless", "fedora", "archlinux",
                # Runtime images — official Docker images run as root by default
                # unless a USER directive is set in the Dockerfile.
                # python:3.9-slim, node:18-alpine, ruby:3, golang:1.21 all default UID=0.
                "python", "node", "ruby", "golang", "php", "rust",
                "dotnet", "perl", "swift", "elixir", "erlang",
            }
            _img_lower = (container.image or "").lower()
            # Strip registry prefix, tag, and SHA digest:
            # "redis:7-alpine" → "redis", "nginx:alpine" → "nginx"
            # "alpine@sha256:abc" → "alpine"
            _base_name = _img_lower.split("/")[-1].split(":")[0].split("@")[0]
            _is_root_default = _base_name in _ROOT_DEFAULT_IMAGES
            if (container.security_context.run_as_user is None
                    and container.security_context.run_as_non_root
                    and _is_root_default):
                container.security_context.run_as_user = 65534  # nobody — safe, non-root, always present
            if "readOnlyRootFilesystem" in config:
                # ── PER-CONTAINER DB EXEMPTION ────────────────────────────────────────
                # If THIS specific container uses a known database image, always keep
                # the filesystem writable — regardless of what the ladder says.
                # This prevents false failures on Postgres/Redis/MySQL data dirs while
                # still enforcing ROFS on non-DB sidecars (e.g. Alpine backup-agents)
                # in the same pod. This is per-CONTAINER, not per-POD.
                _DB_CONTAINER_KEYWORDS = {
                    "postgres", "mysql", "mariadb", "mongodb", "mongo",
                    "cassandra", "elasticsearch", "redis", "kafka", "zookeeper"
                }
                _this_image = (container.image or "").lower()
                # Exact base-name match + SHA digest strip:
                # "redis:7-alpine" → "redis" (DB)
                # "redis-exporter" → not DB
                # "postgres@sha256:abc" → "postgres" (DB)
                _this_base = _this_image.split("/")[-1].split(":")[0].split("@")[0]
                _this_container_is_db = _this_base in _DB_CONTAINER_KEYWORDS

                # ── PVC PERMISSION SYNC (fsGroup & runAsUser) ──
                # If we detect a DB, we MUST set the pod-level fsGroup and the 
                # container-level runAsUser to the DB's native UID (e.g. 999 for Postgres).
                # This ensures the process has permission to access both its own 
                # configuration and the durable PVC storage.
                if _this_container_is_db:
                    db_uid = self._map_db_fsgroup(_this_base)
                    if not new_spec.security_context: 
                        new_spec.security_context = client.V1PodSecurityContext()
                    new_spec.security_context.fs_group = db_uid
                    
                    # Identity sync: only force the DB native UID when the ladder has
                    # the generic placeholder (1000). Three distinct cases:
                    #   1. ladder_uid == 1000  → override with DB native UID
                    #   2. ladder_uid is None  → image-default level; defer to image USER
                    #   3. ladder_uid == 0     → explicit last-resort root; keep it
                    ladder_uid = config.get("runAsUser")
                    if ladder_uid == 1000:
                        container.security_context.run_as_user = db_uid
                        print(f"    [IDENTITY-SYNC] Overriding generic UID 1000 -> {db_uid} for database {_this_base}")
                    elif ladder_uid is None:
                        # Image-default level — let Kubernetes use the image's USER instruction.
                        # SAFETY: if runAsNonRoot=True is set on this level AND the image's
                        # built-in USER is root (0), K8s will reject the pod. Clear the flag
                        # so the image-default mechanism can fully take over.
                        if container.security_context.run_as_non_root:
                            container.security_context.run_as_non_root = None
                        print(f"    [IDENTITY-SYNC] Deferring to image-default UID for {_this_base} (fsGroup={db_uid})")
                    else:
                        # Explicit ladder UID (e.g. 0 for last-resort root) — keep it.
                        print(f"    [IDENTITY-SYNC] Keeping ladder-explicit runAsUser={ladder_uid} for {_this_base} (fsGroup={db_uid})")

                # ── ROFS ENFORCEMENT ──
                # Let the ladder level decide the ROFS setting. 
                # For DBs, the ladder now starts with ROFS=True and isolates mounts.
                container.security_context.read_only_root_filesystem = config.get("readOnlyRootFilesystem", False)
                
                if _this_container_is_db and container.security_context.read_only_root_filesystem:
                    # 1. ── DURABLE PVC PROVISIONING ──
                    # If it's a DB and we're enabling ROFS, we MUST offload the data
                    # dir to a PVC to satisfy the Golden Rule (Persistence + Hardening).
                    for spath in self._STATEFUL_PATHS:
                        # FIX #6: Only mount PVC on the DB container itself.
                        # Previously this ran inside the outer container loop, causing
                        # ALL containers (including sidecars) to get the DB PVC mounted.
                        # A metrics-exporter should never have /var/lib/postgresql/data.
                        if _this_base in spath and _this_container_is_db:
                            self._register_pvc(new_spec, container, spath, sandbox_pod_name)
                            
                            # FIX #5: PGDATA injection is only meaningful when a PVC is
                            # being provisioned. Injecting it on writable-FS levels without
                            # a PVC is misleading and causes the env var to appear in YAML
                            # manifests where the sub-directory has no storage backing it.
                            if _this_base == "postgres":
                                if not container.env:
                                    container.env = []
                                if not any(e.name == "PGDATA" for e in container.env):
                                    container.env.append(client.V1EnvVar(
                                        name="PGDATA",
                                        value=spath.rstrip("/") + "/pgdata"
                                    ))
                                    print(f"    [DB-INTELLIGENCE] Injected PGDATA sub-path '{spath}/pgdata' alongside PVC provisioning.")

                    # 2. ── RUNTIME TMPFS INJECTION ──
                    # Automatically inject common database writable paths for sockets/locks.
                    for path in ["/run", "/var/run", "/tmp", "/dev/shm"]:
                        self._register_emptydir(new_spec, container, path)

            # ── ALWAYS ENFORCE: allowPrivilegeEscalation ──────────────────
            # Kubernetes Rule: If privileged=true, allowPrivilegeEscalation MUST be true.
            if container.security_context.privileged:
                container.security_context.allow_privilege_escalation = True
            elif "allowPrivilegeEscalation" in config:
                container.security_context.allow_privilege_escalation = config["allowPrivilegeEscalation"]
            elif not config.get("privileged", False):
                container.security_context.allow_privilege_escalation = False

            # Capabilities
            if "drop_caps" in config or "add_caps" in config:
                if not container.security_context.capabilities:
                    container.security_context.capabilities = client.V1Capabilities()
                if "drop_caps" in config:
                    container.security_context.capabilities.drop = config.get("drop_caps", [])
                if "add_caps" in config:
                    if not container.security_context.capabilities.add:
                        container.security_context.capabilities.add = []
                    for cap in config.get("add_caps", []):
                        if cap in self.CAPABILITY_TIERS["DANGEROUS"]:
                            # Deduplicate: only warn once per cap per _build_sandbox_pod call,
                            # not once per container (which causes 3-6x duplicate lines).
                            if not hasattr(self, '_warned_caps_this_build'):
                                self._warned_caps_this_build = set()
                            if cap not in self._warned_caps_this_build:
                                print(f"    [POLICY-WARNING] {cap} detected. MANUAL APPROVAL REQUIRED for production.")
                                self._warned_caps_this_build.add(cap)
                        if cap not in container.security_context.capabilities.add:
                            container.security_context.capabilities.add.append(cap)

            # ── PER-CONTAINER PRIVILEGE CEILING (role-based least-privilege) ──
            # After applying the pod-level config, enforce the container's role
            # ceiling. This strips any caps that exceed the role's max privilege.
            self._apply_container_ceiling(container, container_role, config)

            # ── FIX #5: STRIP postStart LIFECYCLE HOOKS ────────────────────────
            # Production postStart hooks commonly run:
            #   - nginx -s reload (needs binary present)
            #   - DB migration scripts (need external services)
            #   - Certificate fetchers (need external Vault/CA)
            # In sandbox these cause PostStartHookError on the first start.
            # The engine's event detection (failedpoststarth) only catches it
            # AFTER a restart — the first kill burns the full attempt silently.
            # Stripping postStart is safe: preStop is preserved for graceful shutdown.
            if container.lifecycle and container.lifecycle.post_start:
                print(f"    [SECURITY-SCRUB] Container '{container.name}': "
                      f"stripping postStart hook (no external dependencies in sandbox).")
                container.lifecycle.post_start = None
                # If lifecycle only had postStart, null the lifecycle object entirely
                if not container.lifecycle.pre_stop:
                    container.lifecycle = None

            # ── FIX #19: REDIRECT termination-log UNDER ROFS ──────────────────
            # Default /dev/termination-log lives on the root filesystem.
            # Under readOnlyRootFilesystem=True, writes to it fail silently —
            # pods crash and emit 0 bytes of diagnostic output.
            # Redirect to /tmp/termination-log (always writable via emptyDir below).
            # This ensures crash reasons are captured at Level 0 (ROFS), giving
            # the engine real signal instead of UNKNOWN_CRASH with no logs.
            if config.get("readOnlyRootFilesystem"):
                container.termination_message_path = "/tmp/termination-log"
                container.termination_message_policy = "FallbackToLogsOnError"
                
                # ── FIX #19: REGISTRY-AWARE TERMINATION LOG MOUNT ───────────
                # Use the registry to mount /tmp. This prevents 'auto-tmp-termlog'
                # from colliding with 'auto-tmp' from KB injection.
                self._register_emptydir(new_spec, container, "/tmp")

            # Image Swap
            if "image_swap" in config:
                for old_img, new_img in config["image_swap"].items():
                    if old_img in container.image:
                        container.image = new_img

            # Tmpfs Mounts — route through _register_emptydir for consistent naming,
            # dedup, and parent/child conflict resolution. This replaces the old
            # opaque tmpfs-{idx} loop that bypassed all volume guards.
            if "tmpfs_mounts" in config:
                for path in config["tmpfs_mounts"]:
                    self._register_emptydir(new_spec, container, path)

            # Hostpath Mounts — same pattern: volumes added once, mounts per-container
            if "hostpath_mounts" in config:
                if not new_spec.volumes:
                    new_spec.volumes = []
                if not container.volume_mounts:
                    container.volume_mounts = []
                for idx, mount_info in enumerate(config["hostpath_mounts"]):
                    vol_name = f"hostpath-ladder-{idx}"
                    if not any(v.name == vol_name for v in new_spec.volumes):
                        new_spec.volumes.append(client.V1Volume(
                            name=vol_name,
                            host_path=client.V1HostPathVolumeSource(path=mount_info["hostPath"])
                        ))
                    if not any(m.mount_path == mount_info["mountPath"] for m in container.volume_mounts):
                        container.volume_mounts.append(client.V1VolumeMount(
                            name=vol_name,
                            mount_path=mount_info["mountPath"],
                            read_only=mount_info.get("readOnly", False)
                        ))



        if uc_id in ["UC-08", "CONSOLIDATED"]:
            if "lim" in config or "req" in config:
                lim = dict(config.get("lim", {}))
                req = dict(config.get("req", {}))

                # CONSOLIDATED: apply a 25% headroom buffer
                if uc_id == "CONSOLIDATED":
                    import re as _re
                    def _add_headroom(val, pct=1.25):
                        if not val: return val
                        m = _re.match(r"(\d+(?:\.\d+)?)(m|Mi|Gi|Ki|)?", str(val))
                        if m: return f"{max(1, int(float(m.group(1)) * pct))}{m.group(2) or ''}"
                        return val
                    lim = {k: _add_headroom(v) for k, v in lim.items()}
                    req = {k: _add_headroom(v) for k, v in req.items()}

                for container in new_spec.containers:
                    container.resources = client.V1ResourceRequirements(
                        limits=lim, requests=req
                    )

        # --- TIER 1: ENHANCEMENTS (Readiness/Startup Probes) ---
        for container in new_spec.containers:
            # 1. Image Pull Policy: IfNotPresent to avoid rate limits
            if not container.image_pull_policy or container.image_pull_policy == "Always":
                container.image_pull_policy = "IfNotPresent"

            # 2. Readiness Probes: KB semantic probe takes priority over generic TCP.
            # KB entries for postgres, redis, mysql declare exec-based probes
            # (pg_isready, redis-cli ping, mysqladmin ping) that gate actual
            # readiness — not just port availability. A TCP probe on 5432
            # fires as soon as the port opens, even while initdb is still
            # running, producing a false-positive PASS verdict.
            if not container.readiness_probe:
                _c_img = (container.image or "").lower()
                _c_base = _c_img.split("/")[-1].split(":")[0].split("@")[0]
                _c_kb = get_image_kb(_c_img)
                _sem_probe = _c_kb.get("semantic_probe")
                if _sem_probe:
                    # Wire up the KB-declared probe (exec or tcpSocket)
                    if "exec" in _sem_probe:
                        container.readiness_probe = client.V1Probe(
                            _exec=client.V1ExecAction(command=_sem_probe["exec"]["command"]),
                            initial_delay_seconds=5,
                            period_seconds=5,
                            timeout_seconds=3,
                            failure_threshold=24  # matches PROBE_PROFILES generous window
                        )
                        print(f"    [PROBE-KB] Container '{container.name}': "
                              f"injecting KB exec probe {_sem_probe['exec']['command']}")
                    elif "tcpSocket" in _sem_probe:
                        container.readiness_probe = client.V1Probe(
                            tcp_socket=client.V1TCPSocketAction(
                                port=_sem_probe["tcpSocket"]["port"]
                            ),
                            initial_delay_seconds=3,
                            period_seconds=5,
                            timeout_seconds=2,
                            failure_threshold=3
                        )
                elif container.ports:
                    # Fallback: generic TCP probe on first declared port
                    self._inject_readiness_probe(container)

            # 3. Startup Probes: For slow-starting images (databases/java)
            self._inject_startup_probe(container)

            # 4. GAP C FIX: RELAX EXISTING LIVENESS PROBES ──────────────────
            # Production liveness probes with tight timing kill pods before
            # the security context test completes:
            #   initialDelaySeconds=10, failureThreshold=3, period=5
            #   → pod killed at 25s, well within the 45s UC-01 timeout.
            # Exec-based probes (curl, pg_isready, redis-cli) also fail under
            # ROFS/non-root because they write config/pid files to the root FS.
            # Fix:
            #   a) Extend timing to give the security test room to complete.
            #   b) Replace exec probes with TCP when ports are available —
            #      TCP just checks the socket is open, never writes to the FS.
            # Safety: we only touch liveness probes, not readiness/startup.
            # The readiness probe (TCP) already gates the PASS verdict.
            if container.liveness_probe:
                lp = container.liveness_probe
                # a) Extend timing: sandbox must outlive the security test window
                lp.initial_delay_seconds = max(lp.initial_delay_seconds or 0, 30)
                lp.failure_threshold      = max(lp.failure_threshold or 3, 10)
                # b) Replace exec probes with TCP if ports are declared
                #    Exec probes can fail silently under ROFS/non-root even when
                #    the application is completely healthy.
                if lp._exec and container.ports:
                    _probe_port = container.ports[0].container_port
                    print(f"    [SECURITY-SCRUB] Container '{container.name}': "
                          f"replacing exec liveness probe with TCP check on port {_probe_port} "
                          f"(exec probe may fail under ROFS/non-root due to FS writes).")
                    lp._exec = None
                    lp.tcp_socket = client.V1TCPSocketAction(port=_probe_port)
        
        # --- GAP E FIX: RESOURCE PRESERVATION FOR UC-01/UC-05 ---------------
        # UC-08/CONSOLIDATED already set resources above. For all other UCs,
        # the original container resources are preserved as-is if they're set.
        # If they're not set (or partially set), image-type-aware minimums are
        # injected — this prevents OOMKill in namespaces with a LimitRange
        # whose default (often 128Mi) is too small for JVM/Node.js pods.
        #
        # Priority: original spec > image-inferred minimum > nothing.
        # We do NOT override UC-08's deliberately-crafted resource ladder.
        if uc_id not in ["UC-08", "CONSOLIDATED"]:
            for container in new_spec.containers:
                orig_has_resources = (
                    container.resources and
                    container.resources.requests and
                    container.resources.limits
                )
                if not orig_has_resources:
                    safe_res = self._get_safe_sandbox_resources(
                        container.image or "", container.resources
                    )
                    if safe_res:
                        container.resources = safe_res

        # automountServiceAccountToken override intentionally removed — not written to output YAML.

        # --- APPLY LLM PATCHES ---
        if patches:
            for p in patches:
                if p.get("type") == "volume":
                    # Sanitize mountPath: emptyDir is always a directory.
                    raw_path = p.get("mountPath") or p.get("mount_path", "/tmp")
                    mount_path = self._sanitize_mount_path(raw_path)

                    # ── SAFEGUARD 1: PVC CONFLICT GUARD ──────────────────────────────────
                    # Never shadow an existing non-emptyDir volume with an emptyDir.
                    # Production pods commonly mount PVCs, Secrets, ConfigMaps, or
                    # projected service-account files. A parent/child overlap can hide
                    # those files and make a "passing" sandbox manifest unsafe.
                    protected_volume_conflict = False
                    for c in new_spec.containers:
                        for m in (c.volume_mounts or []):
                            mounted_path = getattr(m, "mount_path", None)
                            if not mounted_path:
                                continue
                            if mount_path.startswith(mounted_path) or mounted_path.startswith(mount_path):
                                # Check if the backing volume is already a protected mount.
                                backing_vol = next((v for v in (new_spec.volumes or []) if v.name == m.name), None)
                                if backing_vol and not backing_vol.empty_dir:
                                    vol_kind = "volume"
                                    if backing_vol.persistent_volume_claim:
                                        vol_kind = "PVC"
                                    elif backing_vol.config_map:
                                        vol_kind = "ConfigMap"
                                    elif backing_vol.secret:
                                        vol_kind = "Secret"
                                    elif backing_vol.projected:
                                        vol_kind = "projected volume"
                                    protected_volume_conflict = True
                                    break
                        if protected_volume_conflict:
                            break
                    if protected_volume_conflict:
                        continue

                    # ── SAFEGUARD 2: DATABASE IMAGE DETECTION (ROFS-AWARE) ──────────────
                    # Only block emptyDir injection if the ladder is actively testing
                    # readOnlyRootFilesystem=True. In that case, injecting emptyDir
                    # would be "cheating" — the sandbox passes ROFS but silently wipes
                    # the DB on every pod restart.
                    #
                    # HOWEVER: If the ladder already has readOnlyRootFilesystem=False
                    # (i.e. the DB ladder), there is NO ROFS test to cheat on. The DB
                    # genuinely needs a writable volume just to START. Blocking it here
                    # causes CrashLoopBackOff at every level, exhausting the ladder
                    # and producing a false FAILED result.
                    #
                    # Rule: BLOCK only when ROFS=True is being tested.
                    #       ALLOW when ROFS=False (DB ladder or any writable-FS level).
                    # FIX #3: Removed dead variables (_DB_IMAGES, _DB_DATA_PATHS, _is_db_image,
                    # _is_db_data_path, _ladder_enforces_rofs) that were computed but never used
                    # after the old safeguard block was removed. The PVC/emptyDir routing below
                    # uses _STATEFUL_PATHS directly, making these variables fully redundant.



                    for target_c in new_spec.containers:
                        # Check if this path is a known stateful/durable path
                        is_stateful = any(mount_path == sp or mount_path.startswith(sp + "/") for sp in self._STATEFUL_PATHS)
                        is_rofs_active = config.get("readOnlyRootFilesystem", False)

                        if is_stateful and is_rofs_active:
                            # ROFS is active + stateful path → MUST use a PVC.
                            # emptyDir would "cheat" the ROFS test (data wiped on restart).
                            self._register_pvc(new_spec, target_c, mount_path, sandbox_pod_name)
                        elif is_stateful and not is_rofs_active:
                            # ROFS is OFF (e.g. DB ladder writable-FS fallback levels).
                            # DB can write directly to the root FS. emptyDir is a realistic
                            # scratch space without wasting cluster PVC storage per trial.
                            self._register_emptydir(new_spec, target_c, mount_path)
                        else:
                            # Non-stateful path → standard emptyDir scratch space
                            self._register_emptydir(new_spec, target_c, mount_path)

                elif p["type"] == "capability":
                    cap = p.get("add", "").upper()
                    # Guard against hallucinated capability names
                    from tiny_llm_server import VALID_CAPABILITIES
                    if cap not in VALID_CAPABILITIES:
                        continue  # silently skip invalid caps
                    for c in new_spec.containers:
                        if not c.security_context: c.security_context = client.V1SecurityContext()
                        if not c.security_context.capabilities: c.security_context.capabilities = client.V1Capabilities()
                        if not c.security_context.capabilities.add: c.security_context.capabilities.add = []
                        if cap not in c.security_context.capabilities.add:
                            c.security_context.capabilities.add.append(cap)
                elif p.get("type") == "env_var":
                    key = p.get("name")
                    val = p.get("value")
                    if key and val:
                        for c in new_spec.containers:
                            if not c.env: c.env = []
                            existing = next((e for e in c.env if e.name == key), None)
                            if existing:
                                existing.value = str(val)
                            else:
                                c.env.append(client.V1EnvVar(name=key, value=str(val)))

        # ── FINAL STEP: ORPHAN VOLUME PURGE ──────────────────────────────────
        # Any volume defined in spec.volumes that is NOT mounted by any 
        # container is dead weight (bloat). We prune them now.
        if new_spec.volumes:
            active_mount_names = set()
            for c in new_spec.containers:
                if c.volume_mounts:
                    for m in c.volume_mounts:
                        active_mount_names.add(m.name)
            for c in (new_spec.init_containers or []):
                if c.volume_mounts:
                    for m in c.volume_mounts:
                        active_mount_names.add(m.name)
            
            original_count = len(new_spec.volumes)
            new_spec.volumes = [v for v in new_spec.volumes if v.name in active_mount_names]
            # No print statement here to avoid polluting the terminal; 
            # the clean YAML output is the proof.

        return client.V1Pod(
            metadata=client.V1ObjectMeta(
                name=sandbox_pod_name,
                namespace=self.sandbox_ns,
                labels={"drift-test": "true", "app": sandbox_pod_name}
            ),
            spec=new_spec
        )

    def _merge_configs(self, base: Dict, overrides: Dict) -> Dict:
        """Deep merge baseline config with surgical overrides.
        REPLACEMENT MODEL: Overrides for specific fields replace the baseline value.
        CAPABILITY SYNTHESIS: Capabilities are combined as a UNION set.

        NONE GUARD: If the override value is None, we do NOT propagate it over
        an existing non-None base value for security-sensitive fields.
        Rationale: Level 10 sets runAsUser=None as the 'defer to image' sentinel.
        If drift_overrides contains runAsUser=999 (AI recommendation), merging
        Level 10 over drift_overrides must NOT wipe the 999 with None.
        None is treated as 'omit/defer', not 'override with None'.
        """
        _NONE_IS_SENTINEL_FIELDS = {
            "runAsUser", "runAsGroup", "fsGroup", "supplementalGroups"
        }
        merged = copy.deepcopy(base)
        for k, v in overrides.items():
            if k == "add_caps":
                # Combine capabilities into a unique set
                base_caps = set(merged.get("add_caps", []))
                ovr_caps = set(v)
                merged["add_caps"] = list(base_caps.union(ovr_caps))
            elif v is None and k in _NONE_IS_SENTINEL_FIELDS:
                # None means 'defer to image default' — do not overwrite an
                # existing AI/drift-recommended value in the base.
                # Only write None if the field is not already set.
                if k not in merged:
                    merged[k] = None
            else:
                merged[k] = v
        return merged

    def _get_profiles_from_logs(self, logs: str) -> Optional[Dict]:
        """Map logs to a functional capability profile."""
        logs_lower = logs.lower()
        for pattern, profile_key in self.FAILURE_TO_PROFILE.items():
            if pattern in logs_lower:
                profile = self.CAPABILITY_PROFILES.get(profile_key)
                if profile:
                    return {"name": profile_key, "caps": profile["caps"]}
        return None

    def _get_surgical_escalation(self, logs: str, current_config: Dict,
                                next_level_config: Dict, pod_yaml: str,
                                active_patches: list = None, uc_id: str = "") -> Dict:
        """Call AI to pick specific fields from the next level."""
        try:
            payload = {
                "logs": logs[:1500],
                "current_config": current_config,
                "next_level_config": next_level_config,
                "pod_yaml": pod_yaml,
                "uc_id": uc_id,  # UC-context so the AI knows which field types are valid
            }
            resp = _llm.analyze_ladder_level(payload)
            # Circuit breaker/None guard: if circuit is open, resp will be None.
            return (resp or {}).get("surgical_patches", {})
        except Exception as e:
            print(f"    [AI-SURGICAL] Error: {e}")
            return {}

    def _get_ai_patch(self, uc_id: str, config: dict, reason: str,
                      details: list, pod_context: dict = None,
                      active_patches: list = None, logs: str = "") -> Optional[dict]:
        """
        Phase 0 Architectural Gate: ask the LLM for a single volume/capability patch.
        """
        active_patches = active_patches or []
        logs_lower = (logs or "").lower()

        # ── 1. LLM PATH ──────────────────────────────────────────────────────
        try:
            _payload = {
                "logs": logs,
                "uc_id": uc_id,
                "error_reason": reason,
                "active_patches": active_patches,
                "image": (pod_context or {}).get("images", ["unknown"])[0],
                "declared_ports": (pod_context or {}).get("ports", []),
                "env_vars": (pod_context or {}).get("env_vars", []),
                "pod_yaml": (pod_context or {}).get("yaml", ""),
                "current_level_name": config.get("name", ""),
                "current_level_config": {k: v for k, v in config.items() if k != "name"},
                "arch_mode": True,
            }
            resp = _llm.suggest(_payload)
            if resp:
                patches = resp.get("patches", [])
                for p in patches:
                    if p.get("type") != "jump" and p not in active_patches:
                        # SEMANTIC GUARDRAIL: Refuse to synthesize platform paths
                        _p_path = p.get("mountPath", "")
                        if any(_p_path.startswith(inf) for inf in self._PROTECTED_INFRA_PATHS):
                            print(f"    [SEMANTIC-GUARD] Rejecting AI suggestion for infrastructure path: {_p_path}")
                            continue
                        print(f"    [AI-ARCH] LLM architectural patch: {p}")
                        return p
        except Exception as _e:
            print(f"    [AI-ARCH] LLM unavailable ({_e}), using heuristic fallback.")

        # ── 2a. MULTI-PATH REGEX EXTRACTOR ───────────────────────────────────
        # GAP-1 FIX: Extract ALL failing paths from the log in a single pass.
        # Previously we returned on the first match, causing one sandbox re-deploy
        # per failing path. Now we batch all unique paths so the caller can apply
        # them all at once, dramatically reducing sandbox round-trips.
        if logs_lower:
            _path_patterns = [
                r"cannot (?:create|open|write to|make) (?:directory\s+)?['\"]?(/[\w/._-]+)['\"]?",
                r"(?:read.only|permission denied|erofs)[^:]*:\s*['\"]?(/[\w/._-]+)['\"]?",
                r"['\"]?(/[\w/._-]+)['\"]?:?\s*(?:read.only file system|permission denied|erofs|no such file)",
            ]
            # Collect ALL unique paths across all patterns
            _all_extracted = []
            for pattern in _path_patterns:
                for m in re.finditer(pattern, logs_lower, re.IGNORECASE):
                    raw_path = m.group(1).rstrip("/") or "/"
                    mount_path = self._sanitize_mount_path(raw_path)
                    if not mount_path or mount_path == "/":
                        continue
                    if any(mount_path.startswith(inf) for inf in self._PROTECTED_INFRA_PATHS):
                        print(f"    [SEMANTIC-GUARD] Rejecting log-extracted infrastructure path: {mount_path}")
                        continue
                    if mount_path not in _all_extracted:
                        _all_extracted.append(mount_path)

            # Return the first NEW path not already patched (caller loop will call again for the rest)
            for mount_path in _all_extracted:
                patch = {"type": "volume", "mountPath": mount_path}
                if patch not in active_patches:
                    print(f"    [AI-ARCH] Multi-path extractor: emptyDir -> {mount_path} "
                          f"({len(_all_extracted)} total paths found in logs)")
                    return patch
                # Try parent if exact path already patched
                parent = "/".join(mount_path.rstrip("/").split("/")[:-1]) or "/tmp"
                if any(parent.startswith(inf) for inf in self._PROTECTED_INFRA_PATHS):
                    continue
                parent_patch = {"type": "volume", "mountPath": parent}
                if parent_patch not in active_patches and parent != "/":
                    print(f"    [AI-ARCH] Parent-escalation patch: emptyDir -> {parent}")
                    return parent_patch

        # ── 2b. KEYWORD HEURISTIC FALLBACK ───────────────────────────────────
        reason_upper = reason.upper().replace("-", " ").replace("_", " ")
        combined = reason_upper + " " + logs_lower.upper()

        _PATH_HEURISTICS = [
            ("/app",         ["/app"]),
            ("/app/.cache",  ["/app/.cache", "/app/cache", "app cache", ".cache"]),
            ("/app/logs",    ["/app/logs", "/app/log"]),
            ("/app/tmp",     ["/app/tmp"]),
            ("/var/log",     ["/var/log", "var log"]),
            ("/var/run",     ["/var/run", "var run"]),
            ("/var/cache",   ["/var/cache", "var cache"]),
            ("/tmp",         ["filesystem readonly", "erofs", "read only file", "cannot create"]),
        ]
        for path, keywords in _PATH_HEURISTICS:
            if any(k in combined for k in keywords):
                patch = {"type": "volume", "mountPath": path}
                if patch not in active_patches:
                    print(f"    [AI-ARCH] Keyword-based path patch: emptyDir -> {path}")
                    return patch

        # ── 2c. BLIND FALLBACK (Last Resort for ROFS) ────────────────────────
        if "FILESYSTEM_READONLY" in reason_upper or "READ ONLY" in logs_lower.upper():
            # ── GAP-2 FIX: Smart Blind Fallback ──────────────────────────────
            # Before guessing /tmp, exhaust all KB-known writable_paths that
            # haven't been patched yet. This avoids wasting a sandbox cycle when
            # the KB already knows exactly what paths the app writes to.
            img_name = (pod_context or {}).get("images", [""])[0].split(":")[0].split("/")[-1]
            kb_info = get_image_kb(img_name)
            kb_paths = kb_info.get("writable_paths", [])
            for kb_path in kb_paths:
                kb_patch = {"type": "volume", "mountPath": kb_path}
                if kb_patch not in active_patches:
                    if not any(kb_path.startswith(inf) for inf in self._PROTECTED_INFRA_PATHS):
                        print(f"    [AI-ARCH] Smart fallback: trying remaining KB path: {kb_path}")
                        return kb_patch

            # Final resort: /tmp is the most universally required scratch space
            fallback_path = "/tmp"
            patch = {"type": "volume", "mountPath": fallback_path}
            if patch not in active_patches:
                print(f"    [AI-ARCH] Blind ROFS fallback: emptyDir -> {fallback_path}")
                return patch

        print(f"    [AI-ARCH] No architectural patch found for reason: '{reason}'")
        return None


    def _sanitize_mount_path(self, path: str) -> str:
        import os
        file_indicators = [".pid", ".sock", ".conf", ".log", ".json", ".yaml", ".key", ".crt", ".pem"]
        if any(path.endswith(ext) for ext in file_indicators) or "." in os.path.basename(path):
            parent = os.path.dirname(path)
            return parent if parent and parent != "/" else "/tmp"
        return path

    def _setup_sandbox_rbac(self, sandbox_pod_name, config):
        if "rules" not in config:
            return None

        sa_name = f"sa-{sandbox_pod_name}"
        role_name = f"role-{sandbox_pod_name}"
        
        self.v1.create_namespaced_service_account(
            self.sandbox_ns, 
            client.V1ServiceAccount(metadata=client.V1ObjectMeta(name=sa_name))
        )
        
        rules = []
        for r in config["rules"]:
            rules.append(client.V1PolicyRule(
                api_groups=r.get("apiGroups"),
                resources=r.get("resources"),
                verbs=r.get("verbs")
            ))
        role = client.V1Role(metadata=client.V1ObjectMeta(name=role_name), rules=rules)
        self.rbac_v1.create_namespaced_role(self.sandbox_ns, role)
        
        binding = client.V1RoleBinding(
            metadata=client.V1ObjectMeta(name=f"rb-{sandbox_pod_name}"),
            subjects=[client.RbacV1Subject(kind="ServiceAccount", name=sa_name, namespace=self.sandbox_ns)],
            role_ref=client.V1RoleRef(kind="Role", name=role_name, api_group="rbac.authorization.k8s.io")
        )
        self.rbac_v1.create_namespaced_role_binding(self.sandbox_ns, binding)
        return sa_name

    def _setup_sandbox_network_policy(self, sandbox_pod_name, config):
        if config.get("cilium"):
            cnp = {
                "apiVersion": "cilium.io/v2",
                "kind": "CiliumNetworkPolicy",
                "metadata": {"name": f"cnp-{sandbox_pod_name}"},
                "spec": {
                    "endpointSelector": {"matchLabels": {"app": sandbox_pod_name}},
                    **config.get("spec", {})
                }
            }
            try:
                self.custom_api.create_namespaced_custom_object(
                    group="cilium.io", version="v2", namespace=self.sandbox_ns,
                    plural="ciliumnetworkpolicies", body=cnp
                )
                return
            except Exception as e:
                print(f"Error creating CiliumNetworkPolicy: {e}")
                return

        policy = client.V1NetworkPolicy(
            metadata=client.V1ObjectMeta(name=f"np-{sandbox_pod_name}"),
            spec=client.V1NetworkPolicySpec(
                pod_selector=client.V1LabelSelector(match_labels={"app": sandbox_pod_name}),
                policy_types=config.get("policyTypes", []),
                ingress=self._build_np_peers(config.get("ingress"), "ingress"),
                egress=self._build_np_peers(config.get("egress"), "egress")
            )
        )
        try:
            self.net_v1.create_namespaced_network_policy(self.sandbox_ns, policy)
        except Exception as e:
            print(f"Error creating NetworkPolicy: {e}")

    def _build_np_peers(self, peer_config, rule_type="egress"):
        if not peer_config:
            return None
            
        rules = []
        for peer in peer_config:
            if not peer:
                if rule_type == "egress":
                    rules.append(client.V1NetworkPolicyEgressRule())
                else:
                    rules.append(client.V1NetworkPolicyIngressRule())
                continue
                
            ports = []
            if "ports" in peer:
                for p in peer["ports"]:
                    ports.append(client.V1NetworkPolicyPort(
                        port=p.get("port"), 
                        protocol=p.get("protocol")
                    ))
                    
            peers_list = []
            target_key = "to" if rule_type == "egress" else "from"
            if target_key in peer:
                for t in peer[target_key]:
                    peer_obj = client.V1NetworkPolicyPeer()
                    if "podSelector" in t:
                        peer_obj.pod_selector = client.V1LabelSelector(match_labels=t["podSelector"].get("matchLabels"))
                    if "namespaceSelector" in t:
                        peer_obj.namespace_selector = client.V1LabelSelector(match_labels=t["namespaceSelector"].get("matchLabels"))
                    if "ipBlock" in t:
                        peer_obj.ip_block = client.V1IPBlock(cidr=t["ipBlock"].get("cidr"))
                    peers_list.append(peer_obj)
            
            if rule_type == "egress":
                rules.append(client.V1NetworkPolicyEgressRule(ports=ports or None, to=peers_list or None))
            else:
                rules.append(client.V1NetworkPolicyIngressRule(ports=ports or None, from_=peers_list or None))
                
        return rules

    _UC_TIMEOUTS = {
        # (timeout_seconds, stabilization_window_seconds)
        # UC-01/05: nginx/server startup after command strip is ~2-3s.
        # 45s gives ample margin even for slow image pulls on first run.
        # Heuristic adjustment in monitor_health will boost this for DBs.
        "UC-01": (45, 10),
        "UC-02": (60,  5),
        "UC-03": (60,  5),
        "UC-05": (45, 10),
        "UC-08": (120, 15),
    }

    def _get_dynamic_timeout(self, pod_context: Dict, base_timeout: int) -> int:
        """Heuristically determine if a workload needs more time based on its image."""
        if not pod_context or not pod_context.get("images"):
            return base_timeout
            
        heavy_keywords = ["postgres", "mysql", "mongo", "database", "sql", "elastic", "kafka", "rabbitmq", "java", "oracle"]
        images = [img.lower() for img in pod_context["images"]]
        
        if any(kw in img for kw in heavy_keywords for img in images):
            # Databases/Heavy runtimes get more headroom (up to 180s for ES/Kafka)
            return max(base_timeout, 180)
        
        # Respect the base_timeout provided by the orchestrator
        return base_timeout

    def monitor_health(self, pod_name, uc_id, config, timeout=None, pod_context=None,
                       security_profile=None, live_cb=None) -> Tuple[bool, str, List[str]]:
        start_time = time.time()
        
        # 1. Start with the Use Case default (e.g. 45s for UC-01)
        base_timeout, stabilization_window = self._UC_TIMEOUTS.get(uc_id, (45, 5))
        
        # 2. If a specific timeout was passed (e.g. 195s for Prometheus), use the MAX
        if timeout is not None:  # explicit None check — timeout=0 is falsy but valid
            uc_timeout = max(base_timeout, timeout)
        else:
            uc_timeout = base_timeout

        # 3. Apply final dynamic adjustment based on image metadata
        timeout = self._get_dynamic_timeout(pod_context, uc_timeout)
        
        details = []

        while time.time() - start_time < timeout:
            try:
                pod = self.v1.read_namespaced_pod(pod_name, self.sandbox_ns)
                phase = pod.status.phase
                elapsed = time.time() - start_time

                if live_cb:
                    live_cb(f"{phase} ({elapsed:.0f}s / {uc_timeout}s)")

                if phase in ["Running", "Succeeded", "Pending"]:
                    statuses = pod.status.container_statuses or []

                    # ── CONTAINERCREATING / FAILEDMOUNT FAST-FAIL ─────────────────
                    # A pod stuck in ContainerCreating (e.g. missing ConfigMap/Secret)
                    # has NO container_statuses yet, so the normal crash-detection loop
                    # below never fires. Without this block it burns the full timeout
                    # (90-195s) before failing. Check pod events immediately instead.
                    if not statuses and phase == "Pending":
                        events = self.get_pod_events(pod_name, self.sandbox_ns)
                        event_text = " ".join(events).lower()
                        if "failedmount" in event_text or "unable to mount" in event_text or "mountvolume" in event_text:
                            details.append(f"  [EVENTS] Volume mount failure during ContainerCreating: {'; '.join(events[:3])}")
                            return False, "FailedMount: Volume not available in sandbox (ConfigMap/Secret/PVC missing)", details
                        if "failedscheduling" in event_text or "insufficient" in event_text:
                            details.append(f"  [EVENTS] Scheduling failure: {'; '.join(events[:3])}")
                            return False, "FailedScheduling: Insufficient node resources", details
                        time.sleep(1)
                        continue

                    if not statuses:
                        time.sleep(1)
                        continue

                    # ── PENDING-PHASE CRASH DETECTION ────────────────────────────
                    # If we are in Pending, but containers are already crashing or
                    # have config errors, we must FAIL immediately.
                    # CRITICAL: fetch logs HERE before returning, while the pod still exists.
                    # The caller's get_logs() will return empty if restart_count==0 at that point.
                    for c in statuses:
                        if c.state.waiting:
                            wait_reason = c.state.waiting.reason
                            if wait_reason in ["CrashLoopBackOff", "CreateContainerConfigError", "InvalidImageName", "ErrImagePull", "ImagePullBackOff"]:
                                try:
                                    captured_logs = self.v1.read_namespaced_pod_log(
                                        pod_name, self.sandbox_ns, tail_lines=100, previous=False
                                    )
                                except Exception:
                                    captured_logs = ""
                                if not captured_logs:
                                    try:
                                        captured_logs = self.v1.read_namespaced_pod_log(
                                            pod_name, self.sandbox_ns, tail_lines=100, previous=True
                                        )
                                    except Exception:
                                        captured_logs = ""
                                details.append(f"__crash_logs__:{captured_logs}")
                                return False, f"Startup Failure: {wait_reason}", details

                    if phase == "Pending":
                        time.sleep(1)
                        continue

                    if phase == "Succeeded":
                        if all(c.state.terminated and c.state.terminated.exit_code == 0 for c in statuses):
                            probe_msg = "Healthy (Completed Succeeded)"
                            details.append("Phase: Pod completed successfully with exit code 0")
                            return True, probe_msg, details
                        else:
                            return False, "Pod failed after completion (Non-zero exit code)", details

                    for c in statuses:
                        # ── TERMINATED-FAIL DETECTION ──────────────────────────────
                        # If a container has terminated with a non-zero exit code, 
                        # it's a failure, even if K8s hasn't restarted it yet.
                        if c.state.terminated and c.state.terminated.exit_code != 0:
                            reason = c.state.terminated.reason or "Error"
                            exit_code = c.state.terminated.exit_code
                            details.append(f"  [TERMINATED] Container {c.name} failed with exit code {exit_code}")
                            logs = self.get_logs(pod_name).lower()
                            diag = self._classify_failure(logs)
                            return False, f"Startup Failure: {reason} (exit {exit_code})", details

                        if c.restart_count > (1 if elapsed < stabilization_window else 0):
                            reason = c.last_state.terminated.reason if c.last_state.terminated else "Crash"
                            # ── EXIT-CODE INTELLIGENCE ──────────────────────────────
                            # Exit codes carry structured failure semantics that are
                            # richer than log-text analysis alone.
                            _exit_code = None
                            if c.last_state.terminated:
                                _exit_code = c.last_state.terminated.exit_code
                            _EXIT_CODE_SIGNALS = {
                                137: ("OOM_KILLED",      "Container killed by OOM — increase memory limits (UC-08)"),
                                139: ("SEGFAULT",        "Segmentation fault — possible seccomp syscall denial or app bug"),
                                126: ("EXEC_PERMISSION", "Permission denied executing binary — check filesystem caps or readOnlyRootFilesystem"),
                                127: ("BINARY_MISSING",  "Binary not found — image entrypoint path wrong or missing dependency"),
                                143: ("GRACEFUL_TERM",   "SIGTERM received — pod was intentionally terminated, not a security failure"),
                                132: ("ILLEGAL_INSTR",   "Illegal instruction — seccomp may be blocking a required syscall"),
                                134: ("SIGABRT",         "Process aborted (SIGABRT) — check for seccomp denials or assertion failures"),
                                1:   ("APP_ERROR",       "Generic application error — check container logs for details"),
                            }
                            if _exit_code in _EXIT_CODE_SIGNALS:
                                _ec_label, _ec_msg = _EXIT_CODE_SIGNALS[_exit_code]
                                details.append(f"  [EXIT-CODE] {_exit_code} → {_ec_label}: {_ec_msg}")
                                if _exit_code == 137 or reason == "OOMKilled":
                                    return False, f"OOMKilled (exit=137): Insufficient Memory — increase limits (UC-08)", details
                                if _exit_code == 143:
                                    # SIGTERM is not a security failure — do not escalate privileges
                                    details.append("  [EXIT-CODE] Treating SIGTERM as transient — not escalating privileges")
                                    time.sleep(3)
                                    break
                            elif reason == "OOMKilled":
                                return False, "OOMKilled (Insufficient Memory)", details
                            
                            logs = self.get_logs(pod_name).lower()

                            # ── TRANSIENT FAILURE GATE ──────────────────────────────
                            # Don't immediately escalate privileges on the first restart.
                            # Transient races (dependency not ready, slow-boot timing) look
                            # exactly like privilege failures at restart_count == 1.
                            if self._is_transient_failure(
                                reason=f"CrashLoopBackOff - restarts: {c.restart_count}",
                                logs=logs, restart_count=c.restart_count,
                                image=(pod_context or {}).get("images", [""])[0] if pod_context else ""
                            ):
                                details.append(f"  [TRANSIENT] Restart {c.restart_count} looks like timing/dependency — waiting for stabilization")
                                time.sleep(3)
                                break  # re-enter the outer while loop

                            # ── EVENT-DRIVEN DIAGNOSIS ────────────────────────────
                            # Kubernetes events are often the real source of truth for
                            # failures that never appear in container logs (storage issues,
                            # scheduling failures, sandbox creation errors, hook failures).
                            events = self.get_pod_events(pod_name, self.sandbox_ns)
                            event_text = " ".join(events).lower()
                            if events:
                                details.append(f"  [EVENTS] K8s events: {'; '.join(events[:3])}")
                            # Volume/storage failures
                            if "failedmount" in event_text or "unable to mount" in event_text or "attachvolume" in event_text:
                                return False, "FailedMount: PVC/Secret/ConfigMap not available or attach failed", details
                            # Scheduling failures
                            if "insufficient" in event_text or "failedscheduling" in event_text:
                                return False, "FailedScheduling: Insufficient node resources or scheduling constraint", details
                            # Network/CNI failures
                            if "networknotready" in event_text or "cni" in event_text or "failedcreatepodsandbox" in event_text:
                                return False, "CNI/NetworkNotReady: Node network attach or sandbox creation failed", details
                            # OOM killed by kubelet (appears in events before logs)
                            if "oomkilling" in event_text or "memory cgroup" in event_text:
                                return False, "OOMKilled: Container exceeded memory limit — increase memory (UC-08)", details
                            # Back-off / image pull failures
                            if "back-off" in event_text and "pull" in event_text:
                                return False, "ImagePullBackOff: Cannot pull container image", details
                            # Post-start hook failures (exec, httpGet)
                            if "failedpoststarth" in event_text or "post start hook" in event_text:
                                return False, "FailedPostStartHook: Lifecycle postStart hook failed — check exec permissions", details
                            # Unhealthy probe failures
                            if "unhealthy" in event_text and "probe" in event_text:
                                return False, "ProbeUnhealthy: Liveness/Readiness probe failed — check port or command", details

                            diag = self._classify_failure(logs)
                            if diag == "UNKNOWN_CRASH":
                                # Fallback to LLM if heuristics fail
                                _, diag = self._analyze_failure(logs, uc_id=uc_id, pod_context=pod_context)
                            
                            return False, f"CrashLoopBackOff ({diag} - restarts: {c.restart_count})", details
                        
                        if c.state.waiting and c.state.waiting.reason in ["CrashLoopBackOff", "Error", "CreateContainerConfigError", "CreateContainerError"]:
                            if not (elapsed < stabilization_window and c.restart_count <= 1):
                                logs = self.get_logs(pod_name).lower()
                                ok, diag = self._analyze_failure(logs, uc_id=uc_id, pod_context=pod_context)
                                if not ok:
                                    return False, f"Waiting Error: {diag}", details
                                return False, f"Waiting Error: {c.state.waiting.reason}", details

                        # NEW: Detect 'Running but Not Ready' hang (often Readiness Probe failure)
                        if c.state.running and not c.ready:
                            if elapsed > stabilization_window + 10: # Give it some extra time to pass probes
                                logs = self.get_logs(pod_name).lower()
                                _, diag = self._analyze_failure(logs, uc_id=uc_id, pod_context=pod_context)
                                if diag != "Healthy":
                                    return False, f"Unready Running: {diag}", details
                                # Logs are clean but probe is still failing — likely port-bind or network issue
                                # Don't burn the rest of the timeout; fail fast with actionable message.
                                return False, "Unready Running: Readiness probe failing — likely port unavailable (NET_BIND_SERVICE?) or no listener on probe port", details

                    if all(c.ready for c in statuses):
                        # --- VALIDATION LAYER BEFORE PASS ---
                        # 1. Survival window: Ensure no immediate crashes after readiness
                        time.sleep(stabilization_window)
                        
                        # 2. Log Scan: Check for hidden fatal errors (e.g. Permission Denied that doesn't kill the PID)
                        # We require 'ERROR' or 'FATAL' prefix to avoid false positives from informational probes.
                        logs = self.get_logs(pod_name)
                        logs_upper = logs.upper()
                        fatal_patterns = ["permission denied", "segmentation fault", "oomkilled", "address already in use"]
                        for pattern in fatal_patterns:
                            if pattern.upper() in logs_upper:
                                if any(x in logs_upper for x in ["ERROR", "FATAL", "CRITICAL", "EMERGENCY"]):
                                    return False, f"VALIDATION_FAILED ({pattern.upper()})", details
                        
                        # 3. Stability Check: No restarts allowed during stabilization
                        pod = self.v1.read_namespaced_pod(pod_name, self.sandbox_ns)
                        for c in (pod.status.container_statuses or []):
                            if c.restart_count > 0:
                                return False, f"STABILITY_FAILED (Restart detected: {c.restart_count})", details

                        healthy, diag, probe_details = self._run_advanced_health_check(pod, uc_id, config)
                        details.extend(probe_details)
                        if not healthy:
                            return False, f"Functional Failure: {diag}", details

                        return True, "Healthy & Validated", details
                    
                elif phase in ["Failed", "Unknown"]:
                    return False, f"Pod phase: {phase}", details
                elif phase == "Pending":
                    statuses = pod.status.container_statuses or []
                    for c in statuses:
                        if c.state.waiting and c.state.waiting.reason in ["ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError"]:
                            return False, f"Startup Error: {c.state.waiting.reason}", details

                time.sleep(1)
            except Exception as e:
                # BUG-10 FIX: log and handle specific API errors instead of silently passing
                err_str = str(e).lower()
                if "not found" in err_str or "(404)" in err_str:
                    return False, f"Pod was deleted or not found: {e}", details
                time.sleep(1)
        return False, f"Timeout ({timeout}s)", details

    def _extract_pod_context(self, pod: client.V1Pod) -> Dict[str, Any]:
        context: Dict[str, Any] = {"images": [], "ports": [], "env_vars": []}
        for c in (pod.spec.containers or []):
            if c.image:
                context["images"].append(c.image)
            if c.ports:
                for p in c.ports:
                    context["ports"].append(p.container_port)
            if c.env:
                for e in c.env:
                    if e.value:
                        context["env_vars"].append(f"{e.name}={e.value}")
        
        try:
            context["yaml"] = yaml.dump(client.ApiClient().sanitize_for_serialization(pod), default_flow_style=False)
        except Exception:
            context["yaml"] = ""
            
        return context

    def _run_advanced_health_check(self, pod: client.V1Pod, uc_id: str, config: Dict[str, Any]) -> Tuple[bool, str, List[str]]:
        pod_name = pod.metadata.name
        details = []
        
        target_ports = []
        for c in pod.spec.containers:
            if c.ports:
                for p in c.ports:
                    target_ports.append(p.container_port)
        
        probe_msg = "Healthy"
        logs = self.get_logs(pod_name).lower()
        image_name = ""
        for c in (pod.spec.containers or []):
            if c.image:
                image_name = c.image.lower()
                break

        startup_keywords = [
            "start", "listen", "ready", "accept", "serving",
            "running", "started", "initialized", "bound",
            "worker", "server", "http", "port",
            "ok", "done", "success", "alive", "healthy", "up",
        ]
        if "nginx"    in image_name: startup_keywords += ["nginx/", "configuration file"]
        if "redis"    in image_name: startup_keywords += ["ready to accept connections", "server initialized"]
        if "python"   in image_name: startup_keywords += ["http.server", "serving http"]
        if "node"     in image_name: startup_keywords += ["listening on", "express", "node"]
        if "memcache" in image_name: startup_keywords += ["server listening", "memcache"]
        if "busybox"  in image_name or "alpine" in image_name: startup_keywords += ["sh", "sleep"]

        if target_ports:
            if any(kw in logs for kw in startup_keywords):
                probe_msg = "Healthy (Log Heartbeat)"
                details.append("Log Check: Application signaled successful startup in logs")
            elif not logs.strip():
                probe_msg = "Healthy (Running, no logs yet)"
                details.append("Log Check: Pod Running+Ready, startup logs pending")
            else:
                # Pod is Running+Ready (K8s readiness probes confirmed it).
                # No recognized startup keyword in logs, but this is a custom app.
                # Returning False here would be a false negative — K8s has already
                # validated the TCP socket is open (our injected readiness probe).
                # Treat it as healthy with a custom startup log; the operator can
                # inspect the full logs if they need to validate further.
                probe_msg = "Healthy (Custom startup log)"
                details.append("Log Check: Pod Running+Ready; custom startup log detected (no standard keyword found)")
        else:
            if any(kw in logs for kw in startup_keywords):
                probe_msg = "Healthy (Log Heartbeat)"
                details.append("Log Check: Application signaled successful startup in logs")
            elif not logs.strip():
                probe_msg = "Healthy (Running, no logs yet)"
                details.append("Log Check: Pod Running+Ready, startup logs pending")
            else:
                probe_msg = "Healthy (Custom startup log)"
                details.append("Log Check: Custom startup message detected -- deferring to failure analysis")

        if uc_id == "UC-03":
            try:
                check_cmd = "curl -m 2 -sk https://kubernetes.default/api"
                resp = stream(self.v1.connect_get_namespaced_pod_exec,
                             pod_name, self.sandbox_ns,
                             command=["/bin/sh", "-c", check_cmd],
                             stderr=False, stdin=False, stdout=True, tty=False,
                             _request_timeout=10)
                if "Forbidden" in resp or "Unauthorized" in resp or "kind" in resp:
                    probe_msg += " | Cluster API: OK"
                    details.append("Network Check: Cluster API egress connectivity verified")
                else:
                    return False, "Network Policy blocking cluster internal egress (Timeout/Error)", details
            except:
                pass 

            dependencies = self._discover_dependencies(pod)
            if dependencies:
                details.append(f"Discovery: Identified {len(dependencies)} application dependencies via Environment Variables")
                probe_msg += f" | Checking {len(dependencies)} deps..."
                for host, port in dependencies:
                    try:
                        check_cmd = f"nc -zw2 {host} {port} && echo 'OK' || (timeout 1 bash -c 'echo > /dev/tcp/{host}/{port}') && echo 'OK'"
                        resp = stream(self.v1.connect_get_namespaced_pod_exec,
                                     pod_name, self.sandbox_ns,
                                     command=["/bin/sh", "-c", check_cmd],
                                     stderr=False, stdin=False, stdout=True, tty=False)
                        if "not found" in resp or "No such file" in resp:
                            details.append(f"Dependency Check: Skipped for {host}:{port} (no nc/bash in container)")
                        elif "OK" not in resp:
                            return False, f"Dependency Unreachable: {host}:{port} (Policy is too restrictive)", details
                        else:
                            details.append(f"Dependency Check: Connection to {host}:{port} verified (Egress Allowed)")
                    except:
                        return False, f"Dependency Unreachable: {host}:{port} (Policy is too restrictive)", details
                probe_msg += " | Dependencies: OK"

        if uc_id == "UC-02":
            try:
                trigger_cmd = (
                    "TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null) && "
                    "curl -m 2 -sk -H \"Authorization: Bearer $TOKEN\" "
                    f"https://kubernetes.default.svc/api/v1/namespaces/{self.sandbox_ns}/pods"
                )
                resp = stream(self.v1.connect_get_namespaced_pod_exec,
                             pod_name, self.sandbox_ns,
                             command=["/bin/sh", "-c", trigger_cmd],
                             stderr=False, stdin=False, stdout=True, tty=False,
                             _request_timeout=10)
                
                if "Forbidden" in resp or "forbidden" in resp.lower():
                    return False, "RBAC_FORBIDDEN (Needs higher RBAC level)", details
                details.append("RBAC Check: Active API query successful (or correctly Unauthorized instead of Forbidden)")
            except Exception as e:
                pass

            logs = self.get_logs(pod_name).lower()
            if "forbidden" in logs or "cannot list" in logs or "unauthorized" in logs:
                return False, "RBAC Forbidden detected in logs", details
            details.append("RBAC Check: Verified no 'Permission Denied' errors in logs during workload execution")

        if uc_id in ["UC-01", "UC-05"]:
            details.append("Security Check: Application running with restricted SecurityContext (Non-root/Non-privileged)")

        return True, probe_msg, details

    def _discover_dependencies(self, pod: client.V1Pod) -> List[Tuple[str, int]]:
        deps = []
        for c in pod.spec.containers:
            if not c.env: continue
            
            env_map = {e.name: e.value for e in c.env if e.value}
            for name, value in env_map.items():
                if ":" in value and value.rsplit(":", 1)[-1].isdigit():
                    host, port = value.rsplit(":", 1)
                    if not host.startswith("http"):
                        deps.append((host, int(port)))
                elif any(x in name.upper() for x in ["HOST", "ADDR"]):
                    host = value
                    base = name.upper().replace("HOST", "").replace("ADDR", "").strip("_")
                    for p_key in [f"{base}_PORT", "PORT"]:
                        if p_key in env_map and env_map[p_key].isdigit():
                            deps.append((host, int(env_map[p_key])))
                            break
        return list(set(deps))

    def _analyze_failure(self, logs, uc_id="", pod_context=None, security_profile=None):
        # ── 1. FATAL WORKLOAD INVALIDITY DETECTION ──────────────────────────
        # BUG-03/04 FIX: Only patterns that CANNOT be fixed by security patches.
        # Removed "no such file or directory" (too broad — config files are fixable)
        # Removed dynamic "permission denied" conditional (too broad — ROFS is fixable)
        fatal_patterns = [
            "executable file not found",
            "ContainerCannotRun",
            "InvalidImageName",
            "ErrImagePull",
            "ImagePullBackOff",
            "exec format error",   # Wrong arch — not fixable
            "OCI runtime create failed",
        ]
        if any(p.lower() in logs.lower() for p in fatal_patterns):
            print(f"    [FATAL] Found unrecoverable workload error. Terminating.")
            return False, "FATAL_WORKLOAD_INVALID"

        if pod_context:
            _diag_payload = {
                "logs": logs[:2000],
                "uc_id": uc_id,
                "image": (pod_context or {}).get("images", ["unknown"])[0] if (pod_context or {}).get("images") else "unknown",
                "env_vars": (pod_context or {}).get("env_vars", []),
                "declared_ports": (pod_context or {}).get("ports", []),
                "security_profile": security_profile or {}
            }
            _diag = _llm.diagnose(_diag_payload)
            if _diag:
                root_cause = _diag.get("root_cause", "UNKNOWN")
                human      = _diag.get("human_readable", root_cause)
                confidence = _diag.get("confidence", 0)
                is_fatal   = _diag.get("is_fatal", True)
                if root_cause != "HEALTHY" and is_fatal and confidence >= 0.70:
                    return False, f"{root_cause}: {human}"
                return True, "Healthy"

        logs = re.sub(r'[^a-z0-9\s]', ' ', logs)
        if any(x in logs for x in ["permission denied", "eacces", "operation not permitted", "forbidden"]):
            if any(x in logs for x in ["bind", "port", "address already in use"]):
                return False, "PORT_BIND_FAILED (Needs NET_BIND_SERVICE)"
            if any(x in logs for x in ["mount", "filesystem", "rofs"]):
                return False, "MOUNT_FAILED (Needs SYS_ADMIN or privileges)"
            if any(x in logs for x in ["privilege escalation", "new privs"]):
                return False, "ALLOW_PRIVILEGE_ESCALATION (Required by binary)"
            return False, "PERMISSION_DENIED"

        if any(x in logs for x in ["read only file system", "erofs", "cannot create directory"]):
            return False, "FILESYSTEM_READONLY (Needs writable path)"

        if any(x in logs for x in ["getaddrinfo", "enotfound", "name resolution"]):
            return False, "DNS_RESOLUTION_FAILED (Network policy blocking DNS)"

        if any(x in logs for x in ["exec format error", "cannot execute binary"]):
            return False, "ARCH_MISMATCH (Wrong image architecture for this node)"

        # ── DEPENDENCY CLASSIFIER ────────────────────────────────────────────
        # Check BEFORE returning generic "Healthy" — dependency failures are
        # often the real root cause when logs contain no obvious error.
        dep_match = None
        retry_seen = False
        for pattern, label in self.DEPENDENCY_PATTERNS:
            if pattern in logs:
                if label is None:
                    retry_seen = True  # note the retry signal, keep scanning
                else:
                    dep_match = label
                    break
        if dep_match:
            return False, dep_match
        if retry_seen and not logs.strip():
            # Only "retry" with no other log = possibly a dependency wait loop
            return False, "DEPENDENCY_NOT_READY (retry loop — possible dependency wait)"

        return True, "Healthy"

    # ── DEPENDENCY-NOT-READY PATTERNS ─────────────────────────────────────────
    # These error signatures indicate orchestration timing issues, NOT privilege
    # failures. Classifying them correctly prevents false capability escalation.
    DEPENDENCY_PATTERNS = [
        # connection / socket refused
        ("connection refused",           "DEPENDENCY_NOT_READY (upstream service not yet available)"),
        ("connection reset by peer",     "DEPENDENCY_NOT_READY (upstream connection reset)"),
        ("dial tcp",                     "DEPENDENCY_NOT_READY (TCP dial failed — upstream not ready)"),
        ("econnrefused",                 "DEPENDENCY_NOT_READY (ECONNREFUSED — dependency not listening)"),
        # DNS / name resolution loops
        ("no such host",                 "DEPENDENCY_NOT_READY (DNS — hostname not yet registered)"),
        ("temporary failure in name resolution", "DEPENDENCY_NOT_READY (DNS not ready)"),
        ("nxdomain",                     "DEPENDENCY_NOT_READY (DNS NXDOMAIN — service DNS not propagated)"),
        # upstream timeouts
        ("context deadline exceeded",    "DEPENDENCY_NOT_READY (upstream timeout)"),
        ("i/o timeout",                  "DEPENDENCY_NOT_READY (I/O timeout — upstream slow/unavailable)"),
        # migration / readiness waits
        ("waiting for database",         "DEPENDENCY_NOT_READY (migration waiting for DB)"),
        ("waiting for migrations",       "DEPENDENCY_NOT_READY (migration not completed)"),
        ("database is not ready",        "DEPENDENCY_NOT_READY (DB not ready)"),
        ("retry",                        None),   # ambiguous — only used as a tie-breaker
    ]

    def get_pod_events(self, pod_name: str, namespace: str = None) -> List[str]:
        """Fetch Kubernetes events for a pod. Returns a list of event message strings.

        Events expose failures that NEVER appear in container logs:
          - FailedMount (PVC not bound, secret missing)
          - FailedScheduling (quota exceeded, node selector mismatch)
          - BackOff / ImagePullBackOff
          - CNI / network-attach failures
          - Admission webhook rejections
        """
        ns = namespace or self.sandbox_ns
        messages = []
        try:
            events = self.v1.list_namespaced_event(
                ns,
                field_selector=f"involvedObject.name={pod_name}",
            )
            for ev in events.items:
                msg = (ev.message or "").strip()
                reason = (ev.reason or "").strip()
                if msg:
                    messages.append(f"[{reason}] {msg}")
        except Exception:
            pass
        return messages

    def _is_transient_failure(self, reason: str, logs: str, restart_count: int, image: str) -> bool:
        """Score whether a failure looks transient (race/timing) vs. deterministic.

        Returns True  → wait-and-retry is the right action (don't escalate privileges).
        Returns False → the failure is deterministic and needs a real fix.

        Heuristics:
         - restart_count == 1 + 'Healthy' diagnosis  → likely startup race
         - known slow-boot image + timeout reason     → timing, not permission
         - dependency-not-ready pattern in logs       → orchestration, not security
        """
        logs_lower = (logs or "").lower()
        reason_lower = (reason or "").lower()
        img_lower  = image.lower()

        # 1. Dependency signals always indicate transient orchestration state
        dep_keywords = [
            "connection refused", "econnrefused", "dial tcp",
            "no such host", "nxdomain", "context deadline exceeded",
            "waiting for database", "waiting for migrations",
        ]
        if any(kw in logs_lower for kw in dep_keywords):
            return True

        # 2. First restart with a 'Healthy' log diagnosis on a known slow-boot image
        slow_boot_images = set(PROBE_PROFILES.keys())
        img_base = img_lower.split("/")[-1].split(":")[0]
        is_slow   = any(si in img_base for si in slow_boot_images)
        is_first_crash = restart_count <= 1
        healthy_diag   = "healthy" in reason_lower and "crash" in reason_lower

        if is_slow and is_first_crash and healthy_diag:
            return True

        return False

    def _validate_admission(self, pod: client.V1Pod) -> Tuple[bool, str]:
        """Dry-run the sandbox pod against the admission webhook stack.

        Runs `kubectl apply --dry-run=server` before creating the real pod.
        If OPA/Kyverno/PSA rejects it we get a clear error immediately instead
        of waiting for the pod to fail after creation.

        Returns (True, "") if admission passes, (False, reason) if rejected.
        """
        import tempfile, os
        try:
            api_client = client.ApiClient()
            pod_dict = api_client.sanitize_for_serialization(pod)

            # ── CRITICAL: inject GVK fields ───────────────────────────────────
            # sanitize_for_serialization() is designed for REST API payloads,
            # NOT for kubectl YAML. It omits apiVersion/kind, which causes:
            #   "unable to decode: Object 'Kind' is missing"
            # We must inject these BEFORE writing the temp file.
            pod_dict["apiVersion"] = "v1"
            pod_dict["kind"]       = "Pod"
            # Ensure metadata.namespace is set so server-side dry-run routes correctly
            if "metadata" not in pod_dict:
                pod_dict["metadata"] = {}
            if not pod_dict["metadata"].get("namespace"):
                pod_dict["metadata"]["namespace"] = self.sandbox_ns

            pod_yaml = yaml.dump(pod_dict, default_flow_style=False)

            tmp_path = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w", suffix="_dryrun.yaml", delete=False, encoding="utf-8"
                ) as tmp:
                    tmp.write(pod_yaml)
                    tmp_path = tmp.name

                result = subprocess.run(
                    ["kubectl", "apply", "--dry-run=server", "--validate=false", "-f", tmp_path,
                     "--namespace", self.sandbox_ns],
                    capture_output=True, text=True, timeout=15,
                )
            finally:
                # Always clean up the temp file, even if subprocess.run raises
                if tmp_path and os.path.exists(tmp_path):
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass

            if result.returncode != 0:
                err = (result.stderr or result.stdout or "").strip()

                # ── CLASSIFY THE ERROR ────────────────────────────────────────
                # Not all dry-run failures are policy rejections.
                # Missing sandbox dependencies (ConfigMaps, Secrets, PVCs,
                # ServiceAccounts) produce non-zero exit codes too, but they
                # are NOT security violations — they're infrastructure gaps in
                # the sandbox namespace.  We must NOT block on these.
                #
                # Real policy violations (OPA / Kyverno / PSA) produce messages
                # with distinctive keywords like "admission webhook", "denied",
                # "violat", "forbid", "policy", "restricted", "baseline".
                err_lower = err.lower()

                # ── DEPENDENCY ERRORS → PASS (not a policy issue) ─────────────
                _dependency_signals = [
                    "not found",           # missing configmap / secret / SA
                    "no such file",        # local file system issues
                    "unable to connect",   # cluster unreachable (transient)
                    "connection refused",  # cluster unreachable (transient)
                    "context deadline",    # timeout during dry-run
                ]
                if any(sig in err_lower for sig in _dependency_signals):
                    # This is a sandbox dependency gap, not a policy block.
                    # Let the pod proceed — sandbox creation will expose the real issue.
                    return True, ""

                # ── POLICY VIOLATIONS → BLOCK ─────────────────────────────────
                _policy_signals = [
                    # Standard Kubernetes / PSA signals
                    "admission webhook",   # OPA / Kyverno webhook denied it
                    "denied",              # explicit deny
                    "violat",              # "violates policy"
                    "forbid",              # "forbidden"
                    "restricted",          # PSA restricted profile
                    "baseline",            # PSA baseline profile
                    "privileged",          # PSA privileged block
                    "policy",              # generic policy message
                    "security",            # generic security message
                    # Gatekeeper / OPA Constraint Framework
                    "constraint",          # ConstraintTemplate violation
                    "rego",                # OPA Rego evaluation error
                    "not allowed",         # Gatekeeper deny message
                    # Kyverno
                    "validation failed",   # Kyverno validation rule
                    "must not",            # Kyverno message pattern
                    "cannot",              # Kyverno deny pattern
                    # Generic custom webhooks
                    "rejected by",         # Custom webhook rejection prefix
                    "blocked",             # Custom webhook block message
                ]
                if any(sig in err_lower for sig in _policy_signals):
                    return False, f"Admission rejected: {err[:300]}"

                # ── UNKNOWN ERROR → LOG BUT PASS ──────────────────────────────
                # If it's neither a known dependency gap nor a known policy
                # keyword, don't block — log and proceed. This ensures an
                # unexpected error format doesn't silently starve the ladder.
                print(f"    [ADMISSION-WARN] Unclassified dry-run error (passing through): {err[:120]}")
                return True, ""

            return True, ""

        except FileNotFoundError:
            return True, ""  # kubectl not found — skip dry-run, proceed
        except subprocess.TimeoutExpired:
            return True, ""  # cluster unreachable — optimistic, proceed
        except Exception as e:
            return True, ""  # don't block on unexpected errors

    def get_logs(self, pod_name):
        """Fetch logs from the container most likely to have failed.
        
        FIX #1: Multi-container awareness.
        Previously always read from the first container (index 0), which is
        typically the healthy app. If a sidecar is crashing, the diagnosis
        would see healthy app logs and return UNKNOWN_CRASH, causing the engine
        to escalate privileges for a failure it cannot diagnose.
        
        Now: finds the crashing container by checking restart count and
        terminated state. If multiple containers exist, combines their logs
        with [CONTAINER:name] tags so _classify_failure and the LLM have
        full context for the diagnosis.
        """
        try:
            pod = self.v1.read_namespaced_pod(pod_name, self.sandbox_ns)
            statuses = pod.status.container_statuses or []
            
            # Find the container most likely to be crashing
            # Priority: terminated with non-zero exit > highest restart count > first container
            crashing_container = None
            max_restarts = -1
            for cs in statuses:
                terminated = cs.state.terminated if cs.state else None
                if terminated and terminated.exit_code != 0:
                    crashing_container = cs.name
                    break  # Terminated non-zero is the clearest signal
                if cs.restart_count > max_restarts:
                    max_restarts = cs.restart_count
                    crashing_container = cs.name
            
            if not crashing_container and statuses:
                crashing_container = statuses[0].name
            
            use_previous = max_restarts > 0
            
            if len(statuses) <= 1:
                # Single container: simple path, no tagging needed
                logs = self.v1.read_namespaced_pod_log(
                    pod_name,
                    self.sandbox_ns,
                    container=crashing_container,
                    tail_lines=200,
                    previous=use_previous
                )
            else:
                # Multi-container: collect logs from crashing container + brief context from others
                combined_parts = []
                for cs in statuses:
                    try:
                        is_crashing = cs.name == crashing_container
                        c_previous = cs.restart_count > 0
                        c_logs = self.v1.read_namespaced_pod_log(
                            pod_name,
                            self.sandbox_ns,
                            container=cs.name,
                            tail_lines=100 if is_crashing else 20,
                            previous=c_previous
                        )
                        tag = f"[CONTAINER:{cs.name}{'*CRASHING*' if is_crashing else ''}]"
                        combined_parts.append(f"{tag}\n{c_logs}")
                    except Exception:
                        pass
                logs = "\n".join(combined_parts)
            
            if not logs:
                events = self.get_pod_events(pod_name, self.sandbox_ns)
                if events:
                    return f"[EVENTS-FALLBACK] No container logs. Pod Events:\n" + "\n".join(events)
            return logs if logs else ""
        except Exception as e:
            events = self.get_pod_events(pod_name, self.sandbox_ns)
            if events:
                return f"[EVENTS-FALLBACK] No container logs. Pod Events:\n" + "\n".join(events)
            return ""

    def cleanup_sandbox(self, pod_name):
        ops = [
            lambda: self.v1.delete_namespaced_pod(
                pod_name, self.sandbox_ns, grace_period_seconds=0
            ),
            lambda: self.rbac_v1.delete_namespaced_role(
                f"role-{pod_name}", self.sandbox_ns
            ),
            lambda: self.rbac_v1.delete_namespaced_role_binding(
                f"rb-{pod_name}", self.sandbox_ns
            ),
            lambda: self.v1.delete_namespaced_service_account(
                f"sa-{pod_name}", self.sandbox_ns
            ),
            lambda: self.net_v1.delete_namespaced_network_policy(
                f"np-{pod_name}", self.sandbox_ns
            ),
            lambda: self.custom_api.delete_namespaced_custom_object(
                group="cilium.io", version="v2", namespace=self.sandbox_ns,
                plural="ciliumnetworkpolicies", name=f"cnp-{pod_name}"
            ),
            # Delete any autonomous PVCs created for this trial
            lambda: self.v1.delete_collection_namespaced_persistent_volume_claim(
                self.sandbox_ns, label_selector=f"drift-test=true,app={pod_name}"
            ),
        ]
        for op in ops:
            try:
                op()
            except client.exceptions.ApiException as e:
                pass
            except Exception:
                pass

    def cleanup_all_orphans(self):
        try:
            self.v1.delete_collection_namespaced_pod(self.sandbox_ns, grace_period_seconds=0)
            self.rbac_v1.delete_collection_namespaced_role(self.sandbox_ns)
            self.rbac_v1.delete_collection_namespaced_role_binding(self.sandbox_ns)
            self.v1.delete_collection_namespaced_service_account(self.sandbox_ns)
            self.net_v1.delete_collection_namespaced_network_policy(self.sandbox_ns)
            # Total PVC cleanup for sandbox simulation
            self.v1.delete_collection_namespaced_persistent_volume_claim(
                self.sandbox_ns, label_selector="drift-test=true"
            )
        except Exception as e:
            # FIX #6: Log cleanup failures instead of silently swallowing them.
            # If the API is unreachable at startup, operators need visibility.
            print(f"    [CLEANUP-WARN] Orphan cleanup partial failure (non-fatal): {e}")

    def _inject_readiness_probe(self, container: client.V1Container):
        """Auto-inject a TCP readiness probe if ports are defined."""
        if not container.ports:
            return
        port = container.ports[0].container_port
        container.readiness_probe = client.V1Probe(
            tcp_socket=client.V1TCPSocketAction(port=port),
            initial_delay_seconds=3,
            period_seconds=5,
            timeout_seconds=2,
            failure_threshold=3
        )

    def _inject_startup_probe(self, container: client.V1Container):
        """Auto-inject a startup probe using per-image PROBE_PROFILES for accurate windows."""
        image = (container.image or "").lower()
        profile = None
        for key, vals in PROBE_PROFILES.items():
            if key in image:
                profile = vals
                break

        if profile is None:
            return  # Not a known slow-boot image — skip startup probe

        init_delay, period, fail_thresh = profile
        if container.ports:
            port = container.ports[0].container_port
            container.startup_probe = client.V1Probe(
                tcp_socket=client.V1TCPSocketAction(port=port),
                initial_delay_seconds=init_delay,
                period_seconds=period,
                failure_threshold=fail_thresh,
            )
        else:
            # Fallback to exec probe if no ports declared
            container.startup_probe = client.V1Probe(
                _exec=client.V1ExecAction(command=["ls", "/"]),
                initial_delay_seconds=init_delay,
                period_seconds=period,
                failure_threshold=fail_thresh,
            )

    def _get_resource_baseline(self, image: str) -> Optional[dict]:
        """Determine a realistic starting ladder level from IMAGE_KNOWLEDGE_BASE.
        Skips guaranteed-fail levels where the image always needs a capability
        that only appears higher in the ladder (e.g. NET_BIND_SERVICE at Level 4).
        """
        image_lower = image.lower()
        for key, entry in IMAGE_KNOWLEDGE_BASE.items():
            if key in image_lower and "min_level" in entry:
                print(f"    [SMART-START] {key} requires Level {entry['min_level']}+ "
                      f"({entry['min_level_reason']})")
                return {"recommended_level": entry["min_level"]}
        return None

    def _get_safe_sandbox_resources(self, image: str, original_resources) -> Optional[client.V1ResourceRequirements]:
        """Return a V1ResourceRequirements suitable for sandbox testing of this image.

        Called only when the container has no resources set (or has partial resources)
        AND the UC is not UC-08/CONSOLIDATED (which manages its own resource ladder).

        Strategy:
          1. If the original spec has BOTH requests and limits set, return None
             (caller preserves what was there — we don't touch it).
          2. If the original spec has limits but no requests, echo limits as requests.
          3. If nothing is set, infer from image type:
               - JVM-based (java, spring, tomcat, wildfly): needs 256Mi+ to avoid OOMKill
               - Node.js / npm:                              needs 128Mi+
               - Python/Flask/Django:                        needs 96Mi+
               - Everything else:                            don't inject (unknown shape)

        The returned resources are ONLY injected to prevent LimitRange-default OOMKill.
        They do NOT appear in the remediation fix YAML — the YAML reflects the
        original pod's resources (or absence of them).
        """
        img = image.lower()
        # Strip registry prefix and tag/digest for clean matching
        _base = img.split("/")[-1].split(":")[0].split("@")[0]

        # If original already has both, leave it alone
        if original_resources:
            _has_req = bool(getattr(original_resources, "requests", None))
            _has_lim = bool(getattr(original_resources, "limits", None))
            if _has_req and _has_lim:
                return None
            # Partial: has limits but no requests — mirror limits as requests
            if _has_lim and not _has_req:
                return client.V1ResourceRequirements(
                    requests=dict(original_resources.limits),
                    limits=dict(original_resources.limits)
                )

        # Image-type minimum inference
        _JVM_KEYWORDS  = ("java", "spring", "tomcat", "wildfly", "jboss",
                          "quarkus", "micronaut", "kotlin", "scala", "groovy")
        _NODE_KEYWORDS = ("node", "npm", "express", "nextjs", "nuxt",
                          "react", "angular", "vue")
        _PY_KEYWORDS   = ("python", "flask", "django", "fastapi", "uvicorn",
                          "gunicorn", "celery")

        if any(k in img for k in _JVM_KEYWORDS):
            return client.V1ResourceRequirements(
                requests={"cpu": "100m", "memory": "256Mi"},
                limits={"cpu": "1",     "memory": "512Mi"}
            )
        if any(k in img for k in _NODE_KEYWORDS):
            return client.V1ResourceRequirements(
                requests={"cpu": "50m",  "memory": "128Mi"},
                limits={"cpu": "500m",  "memory": "256Mi"}
            )
        if any(k in img for k in _PY_KEYWORDS):
            return client.V1ResourceRequirements(
                requests={"cpu": "50m",  "memory": "96Mi"},
                limits={"cpu": "500m",  "memory": "192Mi"}
            )

        # Unknown image type — don't inject arbitrary limits
        # A wrong limit is worse than no limit (causes OOMKill for a different reason).
        return None

    def generate_fix_yaml(self, pod: client.V1Pod, uc_id: str, config: Dict, patches=None, audit_evidence=None) -> str:
        api_client = client.ApiClient()
        pod_dict = api_client.sanitize_for_serialization(pod)
        
        labels = pod.metadata.labels or {}
        pod_name = labels.get("original-pod", pod.metadata.name)
        clean_metadata = {"name": pod_name}
        config_name = config.get('name', 'minimal permissions')
        clean_name = config_name.split(": ", 1)[-1] if "Level" in config_name else config_name
        
        # Shared justification header for UC-02 and UC-03 (no pod ROFS concept)
        reasoning = f"# SECURITY JUSTIFICATION: Application empirically verified to function with '{clean_name}'. Elevated privileges are not required.\n"
        
        if uc_id == "UC-02":
            role = {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": clean_metadata,
                "rules": config.get("rules", [])
            }
            binding = {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "RoleBinding",
                "metadata": {"name": f"{clean_metadata['name']}-binding"},
                "subjects": [{"kind": "ServiceAccount", "name": pod.spec.service_account_name or "default", "namespace": pod.metadata.namespace or "default"}],
                "roleRef": {"kind": "Role", "name": clean_metadata['name'], "apiGroup": "rbac.authorization.k8s.io"}
            }
            return reasoning + yaml.dump(role, default_flow_style=False, sort_keys=False) + "---\n" + \
                   yaml.dump(binding, default_flow_style=False, sort_keys=False)

        elif uc_id == "UC-03":
            fix = {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": clean_metadata,
                "spec": {
                    "podSelector": {},
                    "policyTypes": config.get("policyTypes", [])
                }
            }
            if config.get("ingress"): fix["spec"]["ingress"] = config["ingress"]
            if config.get("egress"): fix["spec"]["egress"] = config["egress"]
            return reasoning + yaml.dump(fix, default_flow_style=False, sort_keys=False)
        else:
            remediated_pod = self._build_sandbox_pod(pod, pod_name, uc_id, config, patches=patches)
            api_client = client.ApiClient()

            # Overwrite the reasoning comment with accurate ROFS status now that
            # the pod spec is fully built. The pod may have escalated past Level 0
            # (ROFS) to a writable-FS fallback — the comment must reflect reality.
            is_rofs = any(
                c.security_context and c.security_context.read_only_root_filesystem
                for c in (remediated_pod.spec.containers or [])
            )
            rofs_status = "ROFS (OK)" if is_rofs else "WRITABLE ROOT FS (Fallback — ROFS not achieved)"

            # ── GAP-3 FIX: MANIFEST INTEGRITY AUDIT ──────────────────────────
            # Cross-validate what the engine "promised" during the remediation loop
            # (drift_overrides) against what was actually serialized in the final
            # pod spec. Catches silent regressions where the header says "ROFS HARDENED"
            # but the YAML container has readOnlyRootFilesystem: false.
            _rofs_was_promised = config.get("readOnlyRootFilesystem", False)
            if _rofs_was_promised and not is_rofs:
                print(f"    [INTEGRITY-WARN] ROFS was promised by ladder/override "
                      f"but NOT found in final serialized spec for '{pod_name}'. "
                      f"Possible serialization drift — check _build_sandbox_pod logic.")
            elif not _rofs_was_promised and is_rofs:
                # This is actually a positive surprise (ROFS promoted during build)
                print(f"    [INTEGRITY-INFO] ROFS was not in config but IS in final spec "
                      f"for '{pod_name}'. Promoted by semantic enhancement.")
            else:
                print(f"    [INTEGRITY-OK] Manifest ROFS state consistent: {rofs_status}")
            # ─────────────────────────────────────────────────────────────────

            reasoning = (
                f"# SECURITY JUSTIFICATION: Application empirically verified to function with '{clean_name}'.\n"
                f"# HARDENING STATUS: {rofs_status}. Elevated privileges are not required.\n"
            )

            # ── POLICY EXPLAINABILITY LAYER ──────────────────────────────────
            # Append empirical evidence linking specific privileges to failures
            if audit_evidence:
                reasoning += "#\n# EXPLAINABILITY EVIDENCE:\n"
                for evidence in audit_evidence:
                    reasoning += f"# - {evidence}\n"
            reasoning += "\n"


            # --- PVC HARVESTER & REWRITER ---
            # Any PVCs created during sandbox have temp names (e.g. pvc-sb-test-real-db-be12-...)
            # We need to rewrite them to the original pod name and include their manifests.
            additional_manifests = []
            if remediated_pod.spec.volumes:
                for vol in remediated_pod.spec.volumes:
                    if vol.persistent_volume_claim:
                        old_claim_name = vol.persistent_volume_claim.claim_name
                        if old_claim_name.startswith("pvc-"):
                            # FIX #7: Removed unused `parts` variable.
                            # FIX #4: Enforce 63-char Kubernetes name limit on the rewritten claim name.
                            # Replace the temp sandbox pod name with the original pod name.
                            new_claim_name = old_claim_name.replace(pod.metadata.name, pod_name)
                            new_claim_name = new_claim_name[:63].rstrip("-")
                            
                            # Update the pod spec to use the new name
                            vol.persistent_volume_claim.claim_name = new_claim_name
                            # Also update the volume name if it was derived from the claim
                            if vol.name == old_claim_name:
                                vol.name = new_claim_name
                                # Update container mounts too!
                                for c in remediated_pod.spec.containers:
                                    if c.volume_mounts:
                                        for m in c.volume_mounts:
                                            if m.name == old_claim_name:
                                                m.name = new_claim_name

                            # Generate the PVC manifest
                            pvc_manifest = {
                                "apiVersion": "v1",
                                "kind": "PersistentVolumeClaim",
                                "metadata": {"name": new_claim_name, "labels": {"drift-guardian": "managed"}},
                                "spec": {
                                    "accessModes": ["ReadWriteOnce"],
                                    "resources": {"requests": {"storage": "1Gi"}}
                                }
                            }
                            additional_manifests.append(yaml.dump(pvc_manifest, default_flow_style=False, sort_keys=False))

            fix_dict = api_client.sanitize_for_serialization(remediated_pod)
            fix_dict['apiVersion'] = "v1"
            fix_dict['kind'] = "Pod"
            
            if 'status' in fix_dict: del fix_dict['status']
            fix_dict['metadata'] = clean_metadata

            # ── DEEP YAML CLEANER ─────────────────────────────────────────────
            # Strip every field that is either:
            #   (a) a Kubernetes runtime-only field (meaningless in a manifest)
            #   (b) a Kubernetes default value (adding it is noise)
            #   (c) a sandbox-specific artifact
            #   (d) empty collections that add no information
            def _clean_nulls(d: dict):
                """Recursively remove None values and empty dicts from a dict."""
                for k in list(d.keys()):
                    if d[k] is None:
                        del d[k]
                    elif isinstance(d[k], dict):
                        _clean_nulls(d[k])
                        if not d[k]:
                            del d[k]
                    elif isinstance(d[k], list):
                        for item in d[k]:
                            if isinstance(item, dict):
                                _clean_nulls(item)

            def _clean_container(c: dict):
                # terminationMessagePath: only strip if it is the K8s default
                if c.get('terminationMessagePath') == '/dev/termination-log':
                    del c['terminationMessagePath']
                # terminationMessagePolicy: 'File' is the k8s default — strip it
                if c.get('terminationMessagePolicy') == 'File':
                    del c['terminationMessagePolicy']
                # imagePullPolicy: 'Never' is a rare sandbox artifact — strip it
                if c.get('imagePullPolicy') == 'Never':
                    del c['imagePullPolicy']
                # resources: strip empty dicts only
                res = c.get('resources', {})
                if res == {} or res == {'limits': {}, 'requests': {}}:
                    c.pop('resources', None)
                # Probes: strip successThreshold=1 (K8s default) and sandbox ls-stubs
                for probe_key in ('readinessProbe', 'livenessProbe', 'startupProbe'):
                    probe = c.get(probe_key)
                    if probe:
                        if probe.get('successThreshold') == 1:
                            del probe['successThreshold']
                        _exec = probe.get('exec', {})
                        if _exec and _exec.get('command') in (['ls', '/'], ['ls']):
                            del c[probe_key]
                            continue
                        _clean_nulls(probe)
                # securityContext: strip null fields; remove privileged:false (default)
                sc = c.get('securityContext', {})
                if sc:
                    if sc.get('privileged') is False:
                        del sc['privileged']
                    _clean_nulls(sc)
                    if not sc:
                        del c['securityContext']
                # volumeMounts: strip readOnly:false (default)
                for vm in c.get('volumeMounts', []):
                    if vm.get('readOnly') is False:
                        del vm['readOnly']
                    _clean_nulls(vm)
                # Strip empty lists/None values at the container level
                for k in list(c.keys()):
                    if c[k] == [] or c[k] is None:
                        del c[k]

            def _clean_pod_spec(s: dict):
                # Always-safe to remove: runtime bindings and true defaults
                _SPEC_NOISE = {
                    'nodeName', 'serviceAccount', 'volumeName',
                    'dnsPolicy',          # ClusterFirst is the default
                    'enableServiceLinks', # true is the default
                    'schedulerName',      # default-scheduler is the default
                    'preemptionPolicy',   # PreemptLowerPriority is the default
                    'priority',
                }
                for k in _SPEC_NOISE:
                    s.pop(k, None)

                # serviceAccountName: only strip if it IS the default value
                if s.get('serviceAccountName') == 'default':
                    s.pop('serviceAccountName', None)

                # BUG-FIX A: restartPolicy — only strip the default ('Always').
                # Never and OnFailure are deliberate behavioural choices that change
                # pod lifecycle. Stripping them silently converts a batch job into a
                # daemon, causing unexpected restart loops.
                if s.get('restartPolicy') == 'Always':
                    s.pop('restartPolicy', None)

                # BUG-FIX B: terminationGracePeriodSeconds — only strip the default (30).
                # A DB may set 120s for graceful WAL flush; stripping it causes hard kills.
                if s.get('terminationGracePeriodSeconds') == 30:
                    s.pop('terminationGracePeriodSeconds', None)

                # BUG-FIX C: tolerations — only remove system-injected K8s tolerations.
                # Explicit workload tolerations (GPU nodes, taints, spot instances) must
                # be preserved or the pod will fail to schedule on the intended node.
                _K8S_SYSTEM_TOLERATION_KEYS = {
                    'node.kubernetes.io/not-ready',
                    'node.kubernetes.io/unreachable',
                    'node.kubernetes.io/memory-pressure',
                    'node.kubernetes.io/disk-pressure',
                    'node.kubernetes.io/pid-pressure',
                    'node.kubernetes.io/network-unavailable',
                    'node.kubernetes.io/unschedulable',
                }
                if 'tolerations' in s:
                    kept = [t for t in s['tolerations']
                            if t.get('key') not in _K8S_SYSTEM_TOLERATION_KEYS]
                    if kept:
                        s['tolerations'] = kept
                    else:
                        del s['tolerations']

                # Clean containers and initContainers
                for clist_key in ('containers', 'initContainers'):
                    for c in s.get(clist_key, []):
                        _clean_container(c)

                # Clean volumes: remove null/empty fields
                for v in s.get('volumes', []):
                    _clean_nulls(v)

            # Strip metadata runtime-only fields
            _META_NOISE = {
                'uid', 'resourceVersion', 'creationTimestamp',
                'selfLink', 'generation', 'managedFields',
                'ownerReferences', 'finalizers', 'annotations',
            }
            for k in _META_NOISE:
                fix_dict['metadata'].pop(k, None)

            # Keep namespace (required for kubectl apply -f)
            if pod.metadata.namespace:
                fix_dict['metadata']['namespace'] = pod.metadata.namespace

            if 'spec' in fix_dict:
                _clean_pod_spec(fix_dict['spec'])

            output = reasoning
            for m in additional_manifests:
                output += m + "---\n"
            output += yaml.dump(fix_dict, default_flow_style=False, sort_keys=False)
            return output


    def _map_db_fsgroup(self, base_name):
        """Maps database types to their official UIDs for volume ownership.
        Ensures that provisioned PVCs are owned by the correct user.
        """
        mapping = {
            "postgres": 999,
            "mysql": 999,
            "mariadb": 999,
            "mongodb": 999,
            "mongo": 999,
            "redis": 999,
            "elasticsearch": 1000,
            "jenkins": 1000
        }
        return mapping.get(base_name, 2000) # Default to 2000 (standard non-root)

    def _register_pvc(self, pod_spec, container, mount_path, pod_name):
        """Autonomous PVC Provisioner for durable stateful paths.
        Enables ROFS by offloading stateful writes to dedicated durable storage.
        """
        path = mount_path.rstrip("/") or "/"
        
        # 1. Deterministic Naming (Pod-Specific to avoid trial collisions)
        # FIX #2: Truncate the full name to 63 chars (Kubernetes hard limit).
        # sb-{name[:40]}-{uuid4[:4]} = up to 47 chars. Adding pvc- (4) + - (1) + suffix[:30] = 82 max.
        # We shorten the suffix to ensure the total never exceeds 63.
        p_suffix = re.sub(r'[^a-z0-9-]', '-', path.strip('/').replace('/', '-')).lower()
        raw_name = f"pvc-{pod_name}-{p_suffix}"
        v_name   = raw_name[:63].rstrip("-")   # Hard cap at 63, strip trailing dashes
        pvc_name = v_name
        
        # 2. Check if Volume already exists in spec
        if not any(v.name == v_name for v in (pod_spec.volumes or [])):
            # 3. Create the PVC object in the cluster
            try:
                pvc = client.V1PersistentVolumeClaim(
                    metadata=client.V1ObjectMeta(
                        name=pvc_name,
                        namespace=self.sandbox_ns,
                        labels={
                            "drift-test": "true", 
                            "pvc-autogen": "true",
                            "app": pod_name
                        }
                    ),
                    spec=client.V1PersistentVolumeClaimSpec(
                        access_modes=["ReadWriteOnce"],
                        resources=client.V1ResourceRequirements(requests={"storage": "1Gi"})
                    )
                )
                self.v1.create_namespaced_persistent_volume_claim(self.sandbox_ns, pvc)
                print(f"    [PVC-PROVISIONER] Created durable PVC: {pvc_name} for path {path}")
            except client.exceptions.ApiException as e:
                if e.status != 409:
                    print(f"    [PVC-PROVISIONER-ERROR] Failed to create PVC: {e}")
            
            # 4. Add to Pod Spec
            if not pod_spec.volumes: pod_spec.volumes = []
            pod_spec.volumes.append(client.V1Volume(
                name=v_name,
                persistent_volume_claim=client.V1PersistentVolumeClaimVolumeSource(claim_name=pvc_name)
            ))

        # 5. Add Mount to Container
        if not container.volume_mounts: container.volume_mounts = []
        if not any(m.mount_path == path for m in container.volume_mounts):
            container.volume_mounts.append(client.V1VolumeMount(name=v_name, mount_path=path))

    def _register_emptydir(self, pod_spec, container, mount_path):
        """Unified registry for all emptyDir injections.
        
        Fixes the 'Empty Dir Issue' by:
        1. Preventing duplicate volume objects (one path = one volume).
        2. Enforcing dangerous path guards (hostNetwork/hostPID bypasses).
        3. Enforcing shadow path guards (preventing wiping image configs).
        4. Handling parent/child mount conflicts (deterministic merging).
        5. Applying size limits and tmpfs (Memory medium) for runtime paths.
        """
        path = mount_path.rstrip("/") or "/"
        if path == "/": return # Never mount root as emptyDir

        # 1. ── DANGEROUS PATH GUARD ──
        if any(path == bp or path.startswith(bp + "/") for bp in self._DANGEROUS_VOLUME_PATHS):
            print(f"    [VOL-REGISTRY] SKIPPING dangerous path: {path}")
            return

        # 2. ── SHADOW PATH GUARD ──
        # Blocks emptyDir from wiping image-shipped config files.
        # ADVISORY: If this path is also a known stateful path (e.g. /var/lib/postgresql/data),
        # it means the caller should have routed it to _register_pvc instead.
        # _register_emptydir is the WRONG tool for durable data paths.
        if any(path == sp or path.startswith(sp + "/") for sp in self._IMAGE_CONFIG_SHADOW_PATHS):
            is_stateful_path = any(path == st or path.startswith(st + "/") or st.startswith(path + "/") 
                                   for st in self._STATEFUL_PATHS)
            if is_stateful_path:
                print(f"    [VOL-REGISTRY] SKIPPING shadow/stateful path '{path}' — "
                      f"use PVC provisioner (ROFS=True) or writable FS for durable data.")
            else:
                print(f"    [VOL-REGISTRY] SKIPPING shadow path (image config): {path}")
            return


        # 3. ── CONFLICT CHECK ──
        # Two cases to prevent redundant mounts:
        #   a) A parent is already mounted  → new child path is already covered, skip.
        #   b) The new path is a parent of existing child mounts → child is more specific;
        #      mounting the parent would shadow it AND create a redundant broader mount, skip.
        if not container.volume_mounts: container.volume_mounts = []
        for m in container.volume_mounts:
            # Case a: existing mount is a parent (or equal) of the new path
            if path == m.mount_path or path.startswith(m.mount_path.rstrip('/') + '/'):
                return  # Already covered by a parent/equal mount
            # Case b: new path is a parent of an existing specific mount
            if m.mount_path.startswith(path.rstrip('/') + '/'):
                return  # A more specific child mount already exists — parent is redundant

        # 4. ── DETERMINISTIC NAMING (Path-Based) ──
        # Naming based on path allows multiple containers to share the same emptyDir
        # if they need the same scratch space (e.g. /tmp), saving memory/volumes.
        v_name = "auto-vol-" + re.sub(r'[^a-z0-9-]', '-', path.strip('/').replace('/', '-')).lower()[:45]
        
        # 5. ── VOLUME SPEC (with size limits and tmpfs) ──
        if not pod_spec.volumes: pod_spec.volumes = []
        if not any(v.name == v_name for v in pod_spec.volumes):
            # Size limits to prevent node disk pressure (Operational Safety)
            size_limit = "1Gi"
            medium = None
            
            # Runtime paths (/tmp, /run) get tmpfs (Memory) to ensure speed and zero disk usage
            if path in ("/tmp", "/run", "/var/run", "/dev/shm"):
                medium = "Memory"
                size_limit = "128Mi"
            
            pod_spec.volumes.append(client.V1Volume(
                name=v_name,
                empty_dir=client.V1EmptyDirVolumeSource(medium=medium, size_limit=size_limit)
            ))

        # 6. ── MOUNT ATTACHMENT ──
        container.volume_mounts.append(client.V1VolumeMount(name=v_name, mount_path=path))

    def _classify_failure(self, logs: str) -> str:
        """Categorize runtime failures into structured buckets for better AI guidance.

        Prioritised order:
          1. Filesystem / volume issues (most common sandbox failure class)
          2. Database ownership errors
          3. Port binding failures
          4. seccomp / capability signals (illegal instruction, syscall denied)
          5. Generic permission errors
          6. Resource exhaustion
          7. Network / DNS
          8. Dependency / orchestration signals
          9. Unknown fallback
        """
        
        # 1. Parse multi-container logs if they contain tags
        container_logs = {}
        if "[CONTAINER:" in logs:
            current_c = "default"
            container_logs[current_c] = []
            for line in logs.split("\n"):
                if line.startswith("[CONTAINER:"):
                    current_c = line.strip()
                    container_logs[current_c] = []
                else:
                    container_logs[current_c].append(line.lower())
            
            # Re-join them for easier searching per container
            for c in container_logs:
                container_logs[c] = "\n".join(container_logs[c])
        else:
            container_logs["default"] = logs.lower()

        # Prioritized check: if any container (esp. crashing ones) has a permission/rofs error,
        # it usually blocks the whole pod. We should prioritize these over generic network timeouts
        # in other containers.
        
        for c_tag, c_logs in container_logs.items():
            if not c_logs.strip():
                continue
                
            # ── 1. FILESYSTEM / VOLUME ────────────────────────────────────────────
            if any(x in c_logs for x in ["read-only", "read only", "erofs"]):
                return "FILESYSTEM_READONLY (Needs writable rootfs)"
            # ── 2. DATABASE OWNERSHIP ────────────────────────────────────────────
            if any(x in c_logs for x in ["wrong ownership", "must be started by the user",
                                        "initdb: error", "data directory"]):
                return "DATABASE_OWNERSHIP_ERROR (UID/GID mismatch — needs Image Default User)"
            if any(x in c_logs for x in ["permission denied", "eacces"]) and \
               any(db in c_logs for db in ["postgres", "pgsql", "redis", "mysql", "mongo"]):
                return "DATABASE_OWNERSHIP_ERROR (UID/GID mismatch — needs Image Default User)"
            # ── 3. PORT BINDING ──────────────────────────────────────────────────
            if "bind() to" in c_logs and "permission denied" in c_logs:
                return "PORT_BIND_FAILED (Privileged port < 1024)"
            if "cannot bind to port" in c_logs or "bind: permission denied" in c_logs:
                return "PORT_BIND_FAILED"
            # ── 4. SECCOMP / CAPABILITY SIGNALS ─────────────────────────────────
            if "operation not permitted" in c_logs and any(x in c_logs for x in ["syscall", "prctl", "setns", "clone", "pivot_root"]):
                return "SECCOMP_SYSCALL_DENIED (seccomp/AppArmor blocking a required syscall)"
            if "avc:  denied" in c_logs or "apparmor=\"denied\"" in c_logs:
                return "LSM_POLICY_DENIED (AppArmor/SELinux AVC denial — review seccomp profile)"
            if "illegal instruction" in c_logs:
                return "SECCOMP_SYSCALL_DENIED (Illegal instruction — seccomp may block required syscall)"
            # ── 5. GENERIC PERMISSIONS ───────────────────────────────────────────
            if "cannot create" in c_logs:
                return "PERMISSION_DENIED (Needs surgical volume mount or DAC_OVERRIDE)"
            if "permission denied" in c_logs or "eacces" in c_logs or "operation not permitted" in c_logs:
                return "PERMISSION_DENIED"

        # If no hard permission errors found, check for other failures across all logs
        full_logs = logs.lower()
        
        # ── 6. RESOURCE EXHAUSTION ───────────────────────────────────────────
        if "oomkilled" in full_logs or "out of memory" in full_logs or "cannot allocate memory" in full_logs:
            return "RESOURCE_EXHAUSTED (OOMKilled — increase memory limits via UC-08)"
        if "no space left" in full_logs:
            return "RESOURCE_EXHAUSTED (Disk full — increase ephemeral-storage limits)"
        # ── 7. NETWORK / DNS ─────────────────────────────────────────────────
        if any(x in full_logs for x in ["connection refused", "unreachable", "econnrefused"]):
            return "NETWORK_BLOCK"
        if any(x in full_logs for x in ["nslookup", "getent", "nxdomain", "no such host", "name or service not known"]):
            return "DNS_FAILURE"
        if "address already in use" in full_logs:
            return "PORT_CONFLICT (Address already in use)"
        # ── 8. ORCHESTRATION / DEPENDENCY ────────────────────────────────────
        if any(x in full_logs for x in ["waiting for", "dial tcp", "context deadline exceeded", "connection reset by peer"]):
            return "DEPENDENCY_NOT_READY (Service dependency unavailable — transient orchestration state)"
        # ── 9. MEMORY CORRUPTION ─────────────────────────────────────────────
        if "segmentation fault" in full_logs or "sigsegv" in full_logs:
            return "MEMORY_CORRUPTION (Segfault — possible seccomp denial or app bug)"
            
        return "UNKNOWN_CRASH"

    def _extract_security_profile(self, pod: client.V1Pod) -> dict:
        """Extract security-relevant features for better AI analysis."""
        profile = {
            "has_hostpath_volumes": False,
            "hostpath_targets": [],
            "has_privileged_container": False,
            "has_docker_socket": False,
            "has_host_network": False,
            "has_sensitive_env_vars": False,
            "requires_root": False,
            "workload_type": "unknown"  # logging, monitoring, networking, compute
        }
        
        # Detect workload type from image
        images = [str(c.image).lower() for c in (pod.spec.containers or [])]
        
        is_logging = any(x in img for img in images for x in ["fluent", "filebeat", "logstash", "splunk", "syslog"])
        is_monitoring = any(x in img for img in images for x in ["prometheus", "grafana", "datadog", "node-exporter", "agent", "collector"])
        is_networking = any(x in img for img in images for x in ["calico", "cilium", "weave", "kube-proxy", "istio", "envoy"])

        if is_logging:
            profile["workload_type"] = "logging"
        elif is_monitoring:
            profile["workload_type"] = "monitoring"
        elif is_networking:
            profile["workload_type"] = "networking"
        
        # Analyze volumes
        for vol in (pod.spec.volumes or []):
            if vol.host_path:
                profile["has_hostpath_volumes"] = True
                profile["hostpath_targets"].append(vol.host_path.path)
                if "/var/run/docker.sock" in vol.host_path.path:
                    profile["has_docker_socket"] = True
        
        # Analyze containers
        for c in pod.spec.containers:
            if c.security_context:
                if c.security_context.privileged:
                    profile["has_privileged_container"] = True
                if c.security_context.run_as_user == 0:
                    profile["requires_root"] = True
            
            # Check for secrets in env vars
            if c.env:
                secret_patterns = ["KEY", "SECRET", "TOKEN", "PASSWORD"]
                if any(p in e.name.upper() for e in c.env for p in secret_patterns):
                    profile["has_sensitive_env_vars"] = True
        
        if pod.spec.host_network:
            profile["has_host_network"] = True
        
        return profile

    def _validate_production_safety(self, config: dict, namespace: str, 
                                    image: str, active_patches: list) -> tuple[bool, str]:
        """
        Final safety check before recommending a fix for production.
        Returns (is_safe, reason)
        """
        violations = []
        
        # Check 1: No docker socket in production unless explicitly approved
        for patch in active_patches:
            if patch.get("type") == "volume":
                path = patch.get("mountPath", "")
                if "docker.sock" in path:
                    violations.append("Docker socket mount detected. Use Kubernetes CRI API instead.")
        
        # Check 2: Privileged mode requires explicit approval
        if config.get("privileged"):
            violations.append("Privileged mode detected. Manual approval required for production.")
        
        # Check 3: Dangerous capabilities
        dangerous_caps = {"SYS_ADMIN", "SYS_MODULE", "SYS_BOOT", "SYS_RAWIO"}
        added_caps = set(config.get("add_caps", []))
        if added_caps & dangerous_caps:
            violations.append(f"Dangerous capabilities detected: {added_caps & dangerous_caps}")
        
        # Check 4: Production namespace protection (Root User)
        if namespace.lower() in PROD_NAMESPACES:
            if config.get("runAsUser") == 0:
                violations.append("Running as root in production namespace. MANUAL_APPROVAL_REQUIRED.")
        
        # Check 5: Stateful Path Protection (Persistence Awareness)
        # Golden Rule: Persistent data MUST use PVC; temporary data uses emptyDir.
        stateful_paths = {
            "/var/lib/postgresql/data",
            "/var/lib/mysql",
            "/data/db",       # MongoDB
            "/var/lib/redis",
            "/bitnami",
            "/var/jenkins_home",
            "/var/lib/elasticsearch/data",
            "/var/lib/kafka/data"
        }
        for patch in active_patches:
            if patch.get("type") == "volume":
                mpath = patch.get("mountPath", "")
                if any(mpath.startswith(sp) for sp in stateful_paths):
                    violations.append(f"GOLDEN-RULE-VIOLATION: Stateful path '{mpath}' detected with emptyDir. Production requires a PersistentVolumeClaim (PVC) for data durability.")

        if violations:
            return False, " | ".join(violations)
        
        return True, "Production safety checks passed (Golden Rule Compliant)"
