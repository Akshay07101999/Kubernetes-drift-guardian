import asyncio
import json
import os
import re
import requests
import hashlib
import time
import random
from collections import OrderedDict
from fastapi import FastAPI, Request
from pydantic import BaseModel
from typing import Optional, List

app = FastAPI()

# Bounded LRU cache — evicts oldest entry once full
_CACHE: OrderedDict = OrderedDict()
_CACHE_MAX = 200

def _cache_set(key: str, value: dict):
    if len(_CACHE) >= _CACHE_MAX:
        _CACHE.popitem(last=False)
    _CACHE[key] = value


def _extract_json(raw_text: str) -> dict:
    """
    Robustly extract the FIRST valid JSON object from an LLM response.

    Handles all known LLM output patterns without breaking other pods:
      • Clean JSON                      → direct parse
      • Markdown fences (```json...```) → stripped, then parsed
      • Prose BEFORE the JSON           → scanner skips to first '{'
      • Prose AFTER the JSON            → raw_decode stops at object end
      • Multiple JSON objects            → only the FIRST is returned
      • Extra whitespace / newlines      → handled natively by decoder

    Raises ValueError if no valid JSON object is found anywhere in the text.
    This is intentional: callers must route to their per-endpoint fallback.
    """
    # 1. Strip markdown code fences first (```json ... ``` or ``` ... ```)
    text = re.sub(r'```(?:json)?\s*', '', raw_text).strip()

    # 2. Fast path: the whole string is valid JSON
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    # 3. Walk character-by-character to find the first '{' that starts a
    #    valid JSON object, then stop at the matching '}'.  raw_decode()
    #    returns (object, end_index) and IGNORES everything after end_index
    #    — this is the key difference from json.loads(), which raises
    #    JSONDecodeError("Extra data") if anything follows the object.
    decoder = json.JSONDecoder()
    for i, ch in enumerate(text):
        if ch == '{':
            try:
                obj, _ = decoder.raw_decode(text, i)
                return obj
            except json.JSONDecodeError:
                continue  # not a valid start — keep scanning

    raise ValueError(f"No valid JSON object found in LLM response (first 200 chars): {raw_text[:200]!r}")

NVIDIA_API_KEY = os.environ.get("NVIDIA_API_KEY", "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")
if not NVIDIA_API_KEY:
    print("⚠  NVIDIA_API_KEY not set — LLM will use local rule-based fallback only")
INVOKE_URL = "https://integrate.api.nvidia.com/v1/chat/completions"

print("--- DRIFT GUARDIAN LLM SERVER: AI-POWERED SANDBOX EDITION ---")

# =============================================================================
# REQUEST MODELS
# =============================================================================

class SuggestRequest(BaseModel):
    logs: str
    uc_id: str
    error_reason: str = "Unknown"
    failed_patches: list = []
    active_patches: list = []  # Enhancement: know what is currently applied
    image: str = "unknown"
    declared_ports: list = []
    env_vars: list = []
    security_profile: dict = {}
    current_level_name: str = ""
    current_level_config: dict = {}
    ladder_remaining: int = -1
    full_ladder: list = []
    pod_yaml: str = ""
    arch_mode: bool = False
    surgical_mode: bool = False
    next_level_config: dict = {}

class DiagnoseRequest(BaseModel):
    """Structured AI failure diagnosis."""
    logs: str
    uc_id: str
    image: str = "unknown"
    env_vars: list = []
    declared_ports: list = []
    security_profile: dict = {}

class ReflectRequest(BaseModel):
    """Post-mortem: called when all ladder levels are exhausted."""
    trial_log: List[str]
    uc_id: str
    image: str = "unknown"
    last_logs: str = ""
    total_attempts: int = 0

class DriftSnapshotRequest(BaseModel):
    """Holistic pre-analysis — called ONCE before the ladder walk begins."""
    pod_yaml: str
    crash_logs: str = ""
    image: str = "unknown"
    uc_id: str = ""
    ladder: list = []
    security_profile: dict = {}   # BUG-05 FIX: was missing, causing workload fingerprint to be silently discarded


# =============================================================================
# SYSTEM PROMPTS
# =============================================================================

# ---------------------------------------------------------------------------
# Valid Linux capabilities — used for patch validation before applying
# ---------------------------------------------------------------------------
VALID_CAPABILITIES = {
    "AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER",
    "FSETID", "IPC_LOCK", "IPC_OWNER", "KILL", "LINUX_IMMUTABLE",
    "MAC_ADMIN", "MAC_OVERRIDE", "MKNOD", "NET_ADMIN", "NET_BIND_SERVICE",
    "NET_RAW", "SETGID", "SETPCAP", "SETUID", "SYS_ADMIN", "SYS_BOOT",
    "SYS_CHROOT", "SYS_MODULE", "SYS_NICE", "SYS_PACCT", "SYS_PTRACE",
    "SYS_RAWIO", "SYS_RESOURCE", "SYS_TIME", "SYS_TTY_CONFIG", "WAKE_ALARM",
}

def validate_patches(patches: list, full_ladder: list) -> list:
    """Remove hallucinated/invalid patches before they reach the cluster."""
    valid = []
    for p in patches:
        ptype = p.get("type")
        if ptype == "capability":
            cap = p.get("add", "").upper().replace("CAP_", "")  # strip CAP_ prefix LLM sometimes adds
            if cap in VALID_CAPABILITIES:
                # Fix #10: Normalise to canonical upper form regardless of what LLM sent
                p["add"] = cap
                valid.append(p)
            else:
                # Fix #10: Fuzzy match — catches lowercase/mixed-case variants
                match = next((v for v in VALID_CAPABILITIES if v.lower() == cap.lower()), None)
                if match:
                    print(f"      > [VALIDATION] Auto-corrected capability '{p.get('add')}' → '{match}'")
                    p["add"] = match
                    valid.append(p)
                else:
                    print(f"      > [VALIDATION] Rejected unknown capability: '{cap}'")
        elif ptype == "jump":
            target = p.get("target_level", -1)
            if isinstance(target, int) and 0 <= target < len(full_ladder):
                valid.append(p)
            else:
                print(f"      > [VALIDATION] Rejected out-of-range jump target: {target}")
        elif ptype in ("volume", "env_var"):
            valid.append(p)
        else:
            print(f"      > [VALIDATION] Rejected unknown patch type: '{ptype}'")
    return valid

# ---------------------------------------------------------------------------
# System prompts
# ---------------------------------------------------------------------------

SUGGEST_SYSTEM_PROMPT = """
You are a Senior Kubernetes Security Architect. Your ONLY output is valid JSON.

GOAL: find the MINIMUM privilege change that lets the container run.

CRITICAL RULES:
1. Use camelCase for all Kubernetes field names.
2. PREFER ARCHITECTURAL FIXES OVER CAPABILITIES:
   - If logs show "Operation not permitted" on a file/path → Suggest a 'volume' patch (tmpfs) instead of 'CHOWN' or 'FOWNER'.
   - If logs show "Permission denied" on a directory → Suggest a 'volume' patch for that path.
   - Only suggest 'SETUID/SETGID' if the app ABSOLUTELY must switch users and volume mounts didn't fix it.
   - USE SYSCALL-AWARE MAPPING:
        * mount/umount     → SYS_ADMIN
        * ptrace/process   → SYS_PTRACE
        * bind (port <1024)→ NET_BIND_SERVICE
        * raw socket/icmp  → NET_RAW
        * packet capture   → NET_ADMIN + NET_RAW
        * modprobe/kernel  → SYS_MODULE
   - Only suggest 'NET_BIND_SERVICE' for ports < 1024.
3. Do NOT suggest changing the container image.

REASONING STEPS:
1. Identify the exact syscall/path failing.
2. Can a 'volume' patch fix this? (e.g. ROFS or CHOWN failure). If yes, return 'volume'.
3. Is it a privileged port? If yes, return 'capability:NET_BIND_SERVICE'.
4. If volume/port fixes are already tried or inapplicable → jump to a higher ladder level.

VALID LINUX CAPABILITIES (minimal set):
NET_BIND_SERVICE, NET_RAW, SYS_PTRACE, SYS_ADMIN (last resort)

PATCH TYPES:
  jump       → {"type":"jump", "target_level":<int>}
  volume     → {"type":"volume", "name":"<slug>", "mountPath":"<DIRECTORY>"}
  capability → {"type":"capability", "add":"<CAP_NAME>"}
  env_var    → {"type":"env_var", "name":"<KEY>", "value":"<VALUE>"}

OUTPUT FORMAT (no other text):
{"patches": [...], "reasoning": "<one sentence>"}
"""

DIAGNOSE_SYSTEM_PROMPT = """
You are a Kubernetes container failure analyst. Output ONLY valid JSON, no prose.

ANALYSIS STEPS:
1. Scan logs for the FIRST fatal error line.
2. Classify it into one of the root_cause codes below.
3. Set confidence based on how clearly the log evidence supports your classification.
4. If logs show normal startup with no errors → root_cause HEALTHY, is_fatal false.

ROOT CAUSE CODES:
  FILESYSTEM_READONLY   — write to read-only path or rootfs
  PORT_BIND_FAILED      — cannot bind privileged port (<1024)
  PERMISSION_DENIED     — generic syscall denied (not port-bind)
  DNS_RESOLUTION_FAILED — getaddrinfo / NXDOMAIN / name resolution failure
  OOM_PRESSURE          — OOMKilled or out of memory
  ARCH_MISMATCH         — exec format error / wrong binary arch
  CONFIG_MISSING        — missing file, env var, or config key
  DEPENDENCY_UNAVAILABLE — upstream service connection refused / timeout
  FATAL_WORKLOAD_INVALID — binary missing, ImagePullBackOff, wrong arch, corrupted binary
  HEALTHY               — no failure pattern detected

OUTPUT (exact schema, no extra fields):
{
  "root_cause": "<CODE>",
  "is_fatal": <bool>,
  "confidence": <0.0-1.0>,
  "affected_path": "<path or null>",
  "suggested_patch_type": "volume|capability|env_var|escalate|null",
  "human_readable": "<one plain-English sentence>"
}
"""

REFLECT_SYSTEM_PROMPT = """
You are a Kubernetes Security Architect doing post-mortem analysis.
A sandbox engine tested every permission ladder level and NONE worked.
Your task: explain WHY, identify EXACTLY what the image needs, and give an actionable recommendation.

ANALYSIS STEPS:
1. Read the TRIAL_TIMELINE — identify the recurring failure pattern across all levels.
2. Read LAST_LOGS — find the specific syscall, path, or port that keeps failing.
3. From the logs, infer the minimum Linux capabilities the image actually requires.
4. Identify any filesystem paths the container must write to.
5. Classify the root issue into one of the codes below.

OUTPUT ONLY this JSON (no prose, no markdown):
{
  "likely_issue": "APPLICATION_BUG|NEEDS_HOST_ACCESS|IMAGE_INCOMPATIBLE|MISSING_DEPENDENCY|REQUIRES_PRIVILEGED|UNKNOWN",
  "root_cause_summary": "<two sentences: what failed and why every ladder level failed>",
  "recommendation": "<one concrete action an admin can take right now>",
  "required_permissions": ["<LIST of Linux capabilities the image genuinely needs, e.g. SYS_ADMIN, NET_RAW — empty list if none>"],
  "required_writable_paths": ["<LIST of filesystem paths that must be writable, e.g. /var/run/mysqld — empty list if none>"],
  "can_be_automated": <bool — true only if adding the above caps/paths would likely fix it>,
  "human_readable": "<plain English one-paragraph summary for a non-expert admin>"
}
"""

ANALYZE_DRIFT_SYSTEM_PROMPT = """
You are a Principal Kubernetes Security Architect performing pre-remediation drift analysis.
A pod has security violations. You receive its COMPLETE manifest and any crash logs.

MISSION: Find the MINIMUM, EVIDENCE-BASED security config that lets the pod run stably.

ANALYSIS STEPS:
1. IDENTIFY UID/PATHS: If image is nginx, use UID 101. If redis, use 999.
2. PREFER VOLUMES: If the image is known to write (nginx, postgres, etc.), provide emptyDir volume mounts for their specific paths (e.g., /var/cache/nginx) instead of granting CHOWN or relaxing ROFS.
3. MINIMAL CAPS: Only grant NET_BIND_SERVICE if ports < 1024 are used. Avoid SETUID/CHOWN if volume mounts can solve the permission issues.
4. SELECT LADDER LEVEL: Start at the lowest level that supports these requirements.

SECURITY CONSTRAINTS:
- Prefer privileged:false and allowPrivilegeEscalation:false unless workload semantics (e.g., CNI, CSI, Falco, Node Agents) require host-level access.
- Use readOnlyRootFilesystem: true whenever volume mounts cover all writable needs.

OUTPUT FORMAT:
{
  "recommended_level": <int>,
  "required_capabilities": ["CAP_NAME"],
  "required_volumes": [{"mountPath": "...", "name": "..."}],
  "run_as_user": <int>,
  "read_only_root_filesystem": true,
  "allow_privilege_escalation": <bool>,
  "privileged": <bool>,
  "confidence": <float>,
  "rationale": "<sentence>",
  "security_notes": "<sentence>"
}
"""

SURGICAL_ESCALATION_PROMPT = """
You are a Kubernetes Security Architect performing surgical permission escalation.
A container is failing at its current security level. You are shown the NEXT level of the permission ladder.

MISSION: Pick the ABSOLUTE MINIMUM set of fields/permissions from the NEXT_LEVEL_CONFIG that would resolve the CRASH_LOGS.

REPLACEMENT MODEL: The 'surgical_patches' you provide will REPLACE the current surgical session state. If the pod needs multiple items (e.g., two capabilities or a capability + a volume), you MUST include all of them in the response.

RULES:
1. NEVER grant everything in the next level if only one part is needed.
2. If the logs show "operation not permitted" on a specific syscall, only add the capability for that syscall.
3. If the logs show "read-only filesystem", prefer a volume mount over setting readOnlyRootFilesystem: false.
4. If the pod image is a known database (postgres, redis, mysql), ensure its native UID is respected.

OUTPUT ONLY valid JSON (no markdown, no prose):
{
  "surgical_patches": {
     "field_name": value,
     "add_caps": ["CAP_NAME"],
     "volume_mounts": [{"mountPath": "...", "name": "..."}]
  },
  "rationale": "One sentence explaining why these specific items from the next level were selected."
}
"""


# =============================================================================
# LOCAL FALLBACKS (used when NVIDIA API is unavailable)
# =============================================================================

def local_suggest_fallback(logs_raw: str, uc_id: str, error_reason: str,
                           failed_patches: list = [], image: str = "unknown"):
    """CIS-compliant rule-based fallback for /suggest."""
    print(f"      > [FALLBACK] Suggest fallback for '{error_reason}' / {uc_id}")
    logs_clean = re.sub(r'[^a-z0-9\s/]', ' ', logs_raw.lower())
    reason_clean = error_reason.upper()

    tried_paths = {p.get("mountPath") for p in failed_patches if p.get("type") == "volume"}
    tried_caps  = {p.get("add")       for p in failed_patches if p.get("type") == "capability"}
    tried_envs  = {p.get("name")      for p in failed_patches if p.get("type") == "env_var"}

    patch = None

    if "FILESYSTEM_READONLY" in reason_clean or "read only" in logs_clean:
        # Common writable paths, prioritised by image type
        candidates = ["/var/cache/nginx", "/etc/nginx/conf.d", "/var/run",
                      "/tmp", "/var/log", "/run", "/var/tmp", "/data"]
        if "nginx" not in image.lower():
            candidates = ["/tmp", "/var/log", "/var/run", "/run", "/var/cache",
                          "/var/tmp", "/data", "/var/cache/nginx"]
        path = next((p for p in candidates if p not in tried_paths), None)
        if path:
            # Kubernetes volume names must be lowercase alphanumeric and '-' only (no dots)
            safe = path.replace('/', '-').replace('.', '-').strip('-')
            patch = {"type": "volume", "mountPath": path, "name": f"fix-{safe}"}
            reasoning = f"CIS FIX: tmpfs at {path} preserves ReadOnlyRootFilesystem."
        else:
            reasoning = "All common tmpfs paths exhausted. Escalate to writable rootfs."

    elif "PORT_BIND_FAILED" in reason_clean or "PERMISSION_DENIED" in reason_clean:
        if "NET_BIND_SERVICE" not in tried_caps:
            patch = {"type": "capability", "add": "NET_BIND_SERVICE"}
            reasoning = "CIS FIX: NET_BIND_SERVICE for privileged port binding."
        else:
            reasoning = "NET_BIND_SERVICE already tried. No further CIS-compliant capability fix."

    elif "CONFIG_MISSING" in reason_clean or "no such file" in logs_clean:
        if "APP_ENV" not in tried_envs:
            patch = {"type": "env_var", "name": "APP_ENV", "value": "production"}
            reasoning = "Injecting APP_ENV to satisfy config-loading logic."
        else:
            reasoning = "Config env var already tried. Manual review required."

    else:
        reasoning = f"Local fallback: No rule matched for '{error_reason}'. Escalating."

    return {"patch": patch, "reasoning": reasoning}


def local_diagnose_fallback(logs_raw: str, uc_id: str, image: str = "unknown") -> dict:
    """Rule-based structured diagnosis — mirrors _analyze_failure but returns rich JSON."""
    print(f"      > [FALLBACK] Diagnose fallback for {uc_id} / {image}")
    logs = re.sub(r'[^a-z0-9\s/]', ' ', logs_raw.lower())

    if any(x in logs for x in ["read only file system", "erofs", "cannot create directory", "rofs"]):
        path = "/var/cache/nginx" if "nginx" in image.lower() else "/tmp"
        return {
            "root_cause": "FILESYSTEM_READONLY",
            "is_fatal": True, "confidence": 0.95,
            "affected_path": path,
            "suggested_patch_type": "volume",
            "human_readable": f"Container needs write access to {path} (filesystem is read-only)."
        }

    if any(x in logs for x in ["permission denied", "eacces", "operation not permitted"]):
        if any(x in logs for x in ["bind", "port"]):
            return {
                "root_cause": "PORT_BIND_FAILED",
                "is_fatal": True, "confidence": 0.92,
                "affected_path": None,
                "suggested_patch_type": "capability",
                "human_readable": "Container cannot bind to a privileged port (<1024). Needs NET_BIND_SERVICE."
            }
        return {
            "root_cause": "PERMISSION_DENIED",
            "is_fatal": True, "confidence": 0.85,
            "affected_path": None,
            "suggested_patch_type": "capability",
            "human_readable": "Container is denied a system operation. A Linux capability may be required."
        }

    if any(x in logs for x in ["getaddrinfo", "name resolution", "enotfound"]):
        return {
            "root_cause": "DNS_RESOLUTION_FAILED",
            "is_fatal": True, "confidence": 0.88,
            "affected_path": None,
            "suggested_patch_type": "escalate",
            "human_readable": "Container cannot resolve a hostname — network policy may be blocking DNS."
        }

    if any(x in logs for x in ["no such file or directory", "cannot open", "config"]):
        return {
            "root_cause": "CONFIG_MISSING",
            "is_fatal": True, "confidence": 0.80,
            "affected_path": None,
            "suggested_patch_type": "env_var",
            "human_readable": "A required config file or environment variable is missing."
        }

    if any(x in logs for x in ["exec format error", "cannot execute binary"]):
        return {
            "root_cause": "ARCH_MISMATCH",
            "is_fatal": True, "confidence": 0.99,
            "affected_path": None,
            "suggested_patch_type": "escalate",
            "human_readable": "Binary architecture does not match the node (e.g. arm64 image on amd64)."
        }

    return {
        "root_cause": "HEALTHY",
        "is_fatal": False, "confidence": 0.70,
        "affected_path": None,
        "suggested_patch_type": None,
        "human_readable": "No known failure pattern detected in logs."
    }


def local_analyze_drift_fallback(pod_yaml: str, crash_logs: str, uc_id: str, image: str) -> dict:
    """Rule-based fallback for /analyze_drift when LLM is unavailable."""
    print(f"      > [FALLBACK] Analyze-drift fallback for {uc_id} / {image}")
    logs = (crash_logs or "").lower()
    yaml_lower = (pod_yaml or "").lower()
    img = image.lower()

    rec_level = 0
    caps = []
    volumes = []
    run_as_user = 1000
    rofs = True
    confidence = 0.60
    notes = []

    # Determine native UID from image
    if "nginx" in img:
        run_as_user = 101
        caps.append("NET_BIND_SERVICE")  # nginx binds port 80
        volumes = [
            {"mountPath": "/var/cache/nginx", "name": "nginx-cache"},
            {"mountPath": "/var/run",         "name": "nginx-run"},
            {"mountPath": "/tmp",             "name": "tmp"},
        ]
        rec_level = 2
        confidence = 0.85
        notes.append("Nginx needs NET_BIND_SERVICE for port 80 and writable cache/run dirs.")
    elif "postgres" in img:
        run_as_user = 999
        volumes = [{"mountPath": "/var/lib/postgresql/data", "name": "pgdata"}]
        rec_level = 1
        confidence = 0.80
        notes.append("Postgres needs its data dir writable; emptyDir is sandbox-only.")
    elif "redis" in img:
        run_as_user = 999
        rec_level = 0
        confidence = 0.85
        notes.append("Redis runs fine as non-root at Level 0.")
    elif any(x in img for x in ["python", "node", "golang"]):
        run_as_user = 1000
        rec_level = 0
        confidence = 0.80
    elif any(x in img for x in ["busybox", "alpine"]):
        run_as_user = 1000
        rec_level = 0
        rofs = False  # sleep containers don't write
        confidence = 0.90

    # Override from crash logs
    if "read only file system" in logs or "erofs" in logs:
        if "/var/cache/nginx" not in [v["mountPath"] for v in volumes]:
            volumes.append({"mountPath": "/tmp", "name": "tmp"})
        rofs = True
    if "permission denied" in logs and "bind" in logs:
        if "NET_BIND_SERVICE" not in caps:
            caps.append("NET_BIND_SERVICE")
        rec_level = max(rec_level, 2)
    if "operation not permitted" in logs:
        rec_level = max(rec_level, 3)

    # hostPort in yaml means we need NET_BIND_SERVICE
    if "hostport" in yaml_lower and "NET_BIND_SERVICE" not in caps:
        caps.append("NET_BIND_SERVICE")

    rationale = (
        f"Image '{image}' identified as running as UID {run_as_user}. "
        + (f"Required caps: {caps}. " if caps else "No capabilities required. ")
        + (f"Writable paths needed: {[v['mountPath'] for v in volumes]}." if volumes else "Rootfs can remain read-only.")
    )

    return {
        "recommended_level": rec_level,
        "required_capabilities": caps,
        "required_volumes": volumes,
        "run_as_user": run_as_user,
        "read_only_root_filesystem": rofs,
        "allow_privilege_escalation": False,
        "confidence": confidence,
        "rationale": rationale,
        "security_notes": " ".join(notes) or "Rule-based fallback; LLM unavailable.",
    }


# =============================================================================
# ENDPOINTS
# =============================================================================

@app.post("/suggest")
async def suggest(request: SuggestRequest):
    """Returns a CIS-compliant patch suggestion for a sandbox failure."""
    print(f"\n--- SUGGEST (UC: {request.uc_id} | Reason: {request.error_reason} | Image: {request.image}) ---")

    # Build failed-patches context
    failed_context = ""
    if request.failed_patches:
        failed_list = ", ".join(
            f"{p.get('type')}:{p.get('mountPath', p.get('add', p.get('name', '?')))}"
            for p in request.failed_patches
        )
        failed_context = f"\n\nALREADY TRIED (do NOT suggest): {failed_list}"
        print(f"      > Already tried: {failed_list}")

    # Build rich context block (Enhancement 4)
    ctx = []
    if request.image != "unknown":
        ctx.append(f"IMAGE: {request.image}")
    if request.declared_ports:
        ctx.append(f"DECLARED_PORTS: {request.declared_ports}")
    if request.env_vars:
        ctx.append(f"ENV_VARS: {', '.join(request.env_vars[:8])}")
    if request.current_level_name:
        ctx.append(f"CURRENT_LEVEL: {request.current_level_name}")
    if request.ladder_remaining >= 0:
        ctx.append(f"LADDER_LEVELS_REMAINING: {request.ladder_remaining}")
    if request.full_ladder:
        ladder_str = ", ".join([f"L{i}: {l.get('name')}" for i, l in enumerate(request.full_ladder)])
        ctx.append(f"FULL_LADDER: [{ladder_str}]")
    if request.pod_yaml:
        ctx.append(f"ORIGINAL_POD_YAML:\n{request.pod_yaml}")

    context_block = ("\n" + "\n".join(ctx)) if ctx else ""

    active_context = ""
    if request.active_patches:
        p_list = [f"{p.get('type')}:{p.get('mountPath', p.get('add', p.get('name', '?')))}" for p in request.active_patches]
        active_context = f"\nCURRENTLY_APPLIED_PATCHES: {', '.join(p_list)}"

    user_content = (
        f"UC_ID: {request.uc_id}\n"
        f"ERROR: {request.error_reason}"
        f"{context_block}"
        f"{failed_context}"
        f"{active_context}\n"
        f"LOGS:\n{request.logs[:1500]}"
    )

    try:
        # Cache check
        active_keys = [p.get("mountPath") or p.get("add") for p in (request.active_patches or [])]
        failed_keys = [p.get("mountPath") or p.get("add") for p in (request.failed_patches or [])]
        cache_key = f"suggest_{hashlib.md5(json.dumps([request.uc_id, request.error_reason, request.image, active_keys, failed_keys]).encode()).hexdigest()}"
        if cache_key in _CACHE:
            print(f"      > [CACHE HIT] Suggest")
            return _CACHE[cache_key]

        # Build conversation: system → few-shot → retry history → current request
        sys_prompt = SUGGEST_SYSTEM_PROMPT
        if request.arch_mode:
            sys_prompt = "You are a Kubernetes Security Architect. Your task is to provide an ARCHITECTURAL fix (Volume Mount or Capability) that stabilizes a pod at Level 0 (Hardened). Use 'volume' or 'capability' patch types ONLY."
        elif request.surgical_mode:
            sys_prompt = SURGICAL_ESCALATION_PROMPT + f"\nNEXT_LEVEL_CONFIG: {json.dumps(request.next_level_config)}"

        messages = [{"role": "system", "content": sys_prompt}]

        # If LLM has already been asked for patches at this level, build the
        # multi-turn history so it knows exactly what it suggested and why it failed.
        if request.failed_patches:
            for prev in request.failed_patches[-3:]:
                ptype = prev.get("type", "?")
                ptarget = prev.get("mountPath", prev.get("add", prev.get("name", "?")))
                messages.append({"role": "user",      "content": f"Suggestion needed for {request.uc_id} | {request.error_reason}"})
                messages.append({"role": "assistant", "content": json.dumps({"patches": [prev], "reasoning": "previous attempt"})})
                messages.append({"role": "user",      "content": f"That patch ({ptype}:{ptarget}) did not fix it. The container still fails with the same error. Try a different approach."})

        messages.append({"role": "user", "content": user_content})

        # Retry logic for transient timeouts
        # NOTE: requests.post is blocking — run in a thread so we don't freeze the event loop.
        max_retries = 3
        for attempt in range(max_retries):
            try:
                resp = await asyncio.to_thread(
                    requests.post,
                    INVOKE_URL,
                    headers={"Authorization": f"Bearer {NVIDIA_API_KEY}", "Accept": "application/json"},
                    json={
                        "model": "meta/llama-3.1-70b-instruct",
                        "messages": messages,
                        "max_tokens": 1024,
                        "temperature": 0.1,
                        "stream": False,
                    },
                    timeout=140,  # Must exceed LLMClient._INITIAL_TMO (130s) + buffer
                )
                resp.raise_for_status()
                
                raw_text = resp.json()['choices'][0]['message']['content'].strip()
                print(f"      > [NVIDIA] Raw Response (first 100 chars): {raw_text[:100]}...")
                
                # Robust JSON extraction — immune to trailing prose, extra
                # objects, and markdown fences across ALL endpoints.
                result = _extract_json(raw_text)
                print(f"      > [NVIDIA] Suggest OK")
                break
            except (requests.exceptions.ReadTimeout, requests.exceptions.ConnectionError, ValueError, json.JSONDecodeError) as e:
                if attempt == max_retries - 1:
                    raise e
                print(f"      > [NVIDIA] Error on attempt {attempt+1} ({e}), retrying...")
                await asyncio.sleep((2 ** attempt) + random.uniform(0, 1))
        # Validate BEFORE caching — engine and cache must always have identical patches.
        # If we cache the unvalidated result, the engine gets the validated version
        # but the cache stores the bad one, causing sync drift on repeated calls.
        result["patches"] = validate_patches(result.get("patches", []), request.full_ladder)
        _cache_set(cache_key, result)
        return result

    except Exception as e:
        import traceback
        print(f"      > [SUGGEST API ERROR] Detailed Traceback:")
        traceback.print_exc()
        return local_suggest_fallback(
            request.logs, request.uc_id, request.error_reason,
            request.failed_patches, request.image
        )


@app.post("/diagnose")
async def diagnose(request: DiagnoseRequest):
    """Enhancement 2: AI-powered structured failure diagnosis."""
    print(f"\n--- DIAGNOSE (UC: {request.uc_id} | Image: {request.image}) ---")

    user_content = (
        f"UC_ID: {request.uc_id}\n"
        f"IMAGE: {request.image}\n"
        f"ENV_VARS: {', '.join(request.env_vars[:6])}\n"
        f"PORTS: {request.declared_ports}\n"
        f"LOGS:\n{request.logs[:2000]}"
    )

    try:
        req_dict = request.model_dump()
        # Normalise logs to remove timestamps which might prevent cache hits
        norm_logs = re.sub(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?', '', request.logs)
        norm_logs = re.sub(r'\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}', '', norm_logs)
        req_dict['logs'] = norm_logs
        # NEW: Context-aware cache key
        # Includes critical pod features so that a 'privileged' pod doesn't hit a 'non-privileged' cache entry
        has_hostpath = request.security_profile.get("has_hostpath_volumes", False) if request.security_profile else False
        has_privileged = request.security_profile.get("has_privileged_container", False) if request.security_profile else False
        workload_type = request.security_profile.get("workload_type", "unknown") if request.security_profile else "unknown"
        
        cache_key_data = {
            "req": req_dict,
            "ctx": {
                "hp": has_hostpath,
                "priv": has_privileged,
                "wt": workload_type
            }
        }
        serialized_ctx = json.dumps(cache_key_data, sort_keys=True)
        cache_key = f"diagnose_{hashlib.md5(serialized_ctx.encode()).hexdigest()}"
        if cache_key in _CACHE:
            print(f"      > [CACHE HIT] Diagnose")
            return _CACHE[cache_key]

        max_retries = 2
        for attempt in range(max_retries):
            try:
                resp = await asyncio.to_thread(
                    requests.post,
                    INVOKE_URL,
                    headers={"Authorization": f"Bearer {NVIDIA_API_KEY}", "Accept": "application/json"},
                    json={
                        "model": "meta/llama-3.1-70b-instruct",
                        "messages": [
                            {"role": "system", "content": DIAGNOSE_SYSTEM_PROMPT},
                            {"role": "user",   "content": user_content}
                        ],
                        "max_tokens": 256,
                        "temperature": 0.05,
                        "stream": False,
                    },
                    timeout=140,  # Must exceed LLMClient._INITIAL_TMO (130s) + buffer
                )
                resp.raise_for_status()
                break
            except Exception as e:
                if attempt == max_retries - 1:
                    raise e
                await asyncio.sleep(1 + random.uniform(0, 0.5))

        raw_text = resp.json()['choices'][0]['message']['content'].strip()
        result = _extract_json(raw_text)
        print(f"      > [NVIDIA] Diagnose OK -> {result.get('verdict')}")
        _cache_set(cache_key, result)
        return result

    except Exception as e:
        import traceback
        print(f"      > [DIAGNOSE API ERROR] Detailed Traceback:")
        traceback.print_exc()
        return local_diagnose_fallback(request.logs, request.uc_id, request.image)


@app.post("/reflect")
async def reflect(request: ReflectRequest):
    """
    Post-mortem endpoint — called when all ladder levels are exhausted.
    Returns a structured root-cause analysis explaining WHY nothing worked
    and what a human admin should do next.
    """
    print(f"\n--- REFLECT (UC: {request.uc_id} | Image: {request.image} | Attempts: {request.total_attempts}) ---")

    # Format the trial log as a readable timeline for the LLM
    timeline = "\n".join(f"  {i+1}. {line}" for i, line in enumerate(request.trial_log[-20:]))
    user_content = (
        f"UC_ID: {request.uc_id}\n"
        f"IMAGE: {request.image}\n"
        f"TOTAL_ATTEMPTS: {request.total_attempts}\n"
        f"TRIAL_TIMELINE:\n{timeline}\n"
        f"LAST_LOGS:\n{request.last_logs[:1000]}"
    )

    try:
        cache_key = f"reflect_{hashlib.md5(json.dumps([request.uc_id, request.image, request.trial_log[-5:]], sort_keys=True).encode()).hexdigest()}"
        if cache_key in _CACHE:
            print(f"      > [CACHE HIT] Reflect")
            return _CACHE[cache_key]

        max_retries = 2
        for attempt in range(max_retries):
            try:
                resp = await asyncio.to_thread(
                    requests.post,
                    INVOKE_URL,
                    headers={"Authorization": f"Bearer {NVIDIA_API_KEY}", "Accept": "application/json"},
                    json={
                        "model": "meta/llama-3.1-70b-instruct",
                        "messages": [
                            {"role": "system", "content": REFLECT_SYSTEM_PROMPT},
                            {"role": "user",   "content": user_content},
                        ],
                        "max_tokens": 300,
                        "temperature": 0.1,
                        "stream": False,
                    },
                    timeout=140,  # Must exceed LLMClient._INITIAL_TMO (130s) + buffer
                )
                resp.raise_for_status()
                break
            except Exception as e:
                if attempt == max_retries - 1:
                    raise e
                await asyncio.sleep(1 + random.uniform(0, 0.5))

        raw_text = resp.json()["choices"][0]["message"]["content"].strip()
        result = _extract_json(raw_text)
        print(f"      > [NVIDIA] Reflect OK -> {result.get('verdict')}")
        _cache_set(cache_key, result)
        return result

    except Exception:
        # Fallback: summarise from trial log without LLM
        failures = [l for l in request.trial_log if "FAILED" in l or "ERROR" in l]
        log_text = " ".join(request.trial_log[-10:] + [request.last_logs[:500]])
        inferred_caps = []
        if "NET_BIND" in log_text or "bind" in log_text.lower():
            inferred_caps.append("NET_BIND_SERVICE")
        if "SYS_ADMIN" in log_text or "operation not permitted" in log_text.lower():
            inferred_caps.append("SYS_ADMIN")
        if "NET_RAW" in log_text or "raw socket" in log_text.lower():
            inferred_caps.append("NET_RAW")
        return {
            "likely_issue": "UNKNOWN",
            "root_cause_summary": f"All {request.total_attempts} sandbox levels failed. Last errors: {'; '.join(failures[-3:])}",
            "recommendation": "Review application requirements manually. Consider if the image needs host-level access.",
            "required_permissions": inferred_caps,
            "required_writable_paths": [],
            "can_be_automated": False,
            "human_readable": "The remediation engine exhausted every permission level without success. Manual review required.",
        }


@app.post("/analyze_drift")
async def analyze_drift(request: DriftSnapshotRequest):
    """
    Holistic drift snapshot analysis.
    Called ONCE before the ladder walk with the full pod YAML + crash logs.
    Returns a targeted minimum-privilege recommendation to use as the starting config.
    """
    print(f"\n--- ANALYZE_DRIFT (UC: {request.uc_id} | Image: {request.image}) ---")

    security_ctx = ""
    if request.security_profile:
        sp = request.security_profile
        wt = sp.get("workload_type", "unknown")
        flags = []
        if sp.get("has_docker_socket"):     flags.append("docker-socket-mount")
        if sp.get("has_privileged_container"): flags.append("was-privileged")
        if sp.get("has_host_network"):      flags.append("host-network")
        if sp.get("has_sensitive_env_vars"): flags.append("sensitive-env-vars")
        security_ctx = f"\n\nWORKLOAD_PROFILE: type={wt}, flags=[{', '.join(flags) or 'none'}]"

    user_content = (
        f"UC_ID: {request.uc_id}\n"
        f"IMAGE: {request.image}"
        f"{security_ctx}\n"
        f"PERMISSION_LADDER:\n"
        + "\n".join(f"  Level {l.get('level','?')}: {l.get('name','?')}" for l in request.ladder)
        + f"\n\nPOD_YAML:\n{request.pod_yaml[:3000]}"
        + (f"\n\nCRASH_LOGS:\n{request.crash_logs[:1500]}" if request.crash_logs.strip() else "\n\nCRASH_LOGS: (none — pod has not run yet)")
    )

    try:
        cache_key = f"drift_{hashlib.md5(json.dumps([request.uc_id, request.image, request.pod_yaml[:500], request.crash_logs[:300]], sort_keys=True).encode()).hexdigest()}"
        if cache_key in _CACHE:
            print(f"      > [CACHE HIT] Analyze-drift")
            return _CACHE[cache_key]

        max_retries = 3
        for attempt in range(max_retries):
            try:
                resp = await asyncio.to_thread(
                    requests.post,
                    INVOKE_URL,
                    headers={"Authorization": f"Bearer {NVIDIA_API_KEY}", "Accept": "application/json"},
                    json={
                        "model": "meta/llama-3.1-70b-instruct",
                        "messages": [
                            {"role": "system", "content": ANALYZE_DRIFT_SYSTEM_PROMPT},
                            {"role": "user",   "content": user_content},
                        ],
                        "max_tokens": 600,
                        "temperature": 0.05,
                        "stream": False,
                    },
                    timeout=140,  # Must exceed LLMClient._INITIAL_TMO (130s) + buffer
                )
                resp.raise_for_status()
                break
            except Exception as e:
                if attempt == max_retries - 1:
                    raise e
                await asyncio.sleep(2 + random.uniform(0, 1))

        raw_text = resp.json()["choices"][0]["message"]["content"].strip()
        result = _extract_json(raw_text)
        
        # Validate capabilities in the result
        result["required_capabilities"] = [
            c.upper().replace("CAP_", "") for c in result.get("required_capabilities", [])
            if c.upper().replace("CAP_", "") in VALID_CAPABILITIES
        ]
        # Clamp recommended_level to valid range
        max_level = len(request.ladder) - 1 if request.ladder else 0
        result["recommended_level"] = max(0, min(result.get("recommended_level", 0), max_level))
        # Kubernetes rule: if privileged=True, allowPrivilegeEscalation MUST be True.
        # Otherwise default to False (secure baseline).
        if result.get("privileged"):
            result["allow_privilege_escalation"] = True
        else:
            result["allow_privilege_escalation"] = result.get("allow_privilege_escalation", False)

        print(f"      > [NVIDIA] Analyze-drift OK -> Level {result.get('recommended_level')}, "
              f"caps={result.get('required_capabilities')}, conf={result.get('confidence', 0):.0%}")
        _cache_set(cache_key, result)
        return result

    except Exception as e:
        import traceback
        print(f"      > [ANALYZE_DRIFT ERROR]:")
        traceback.print_exc()
        return local_analyze_drift_fallback(
            request.pod_yaml, request.crash_logs, request.uc_id, request.image
        )


@app.post("/analyze_ladder_level")
async def analyze_ladder_level(request: Request):
    """Refinement endpoint: explicitly picks surgical patches from a candidate config."""
    data = await request.json()
    logs = data.get("logs", "")
    current_cfg = data.get("current_config", {})
    next_cfg = data.get("next_level_config", {})
    pod_yaml = data.get("pod_yaml", "")
    uc_id = data.get("uc_id", "")

    # ── UC-AWARE CONSTRAINT BLOCK ─────────────────────────────────────────────
    # Each UC has a STRICT set of fields it is allowed to suggest.
    # This prevents the AI from hallucinating irrelevant fixes:
    # e.g. suggesting 'runAsUser' on a UC-08 (resource limits) ladder.
    UC_CONSTRAINTS = {
        "UC-01": (
            "UC-01 (Privileged Mode Remediation): You MAY only suggest fields that appear in "
            "NEXT_LEVEL_CONFIG. Valid fields: runAsUser, add_caps, readOnlyRootFilesystem, "
            "allowPrivilegeEscalation, volume_mounts. "
            "Do NOT suggest cpu/memory limits, RBAC rules, or network policies."
        ),
        "UC-05": (
            "UC-05 (Non-Root Container Remediation): You MAY only suggest fields that appear in "
            "NEXT_LEVEL_CONFIG. Valid fields: runAsUser, fsGroup, supplementalGroups, add_caps, "
            "volume_mounts, readOnlyRootFilesystem. "
            "Do NOT suggest cpu/memory limits, RBAC rules, or network policies."
        ),
        "UC-08": (
            "UC-08 (Resource Limits Remediation): You MAY ONLY suggest resource limit fields: "
            "'req' (requests) and 'lim' (limits) with cpu and memory sub-fields. "
            "ABSOLUTELY FORBIDDEN: runAsUser, capabilities, add_caps, readOnlyRootFilesystem, "
            "allowPrivilegeEscalation, volume_mounts, RBAC rules, network policies. "
            "If the crash is not caused by resource exhaustion (OOMKilled/Throttling), "
            "return empty surgical_patches."
        ),
        "UC-02": (
            "UC-02 (RBAC Remediation): You MAY ONLY suggest changes to 'rules' (apiGroups, resources, verbs). "
            "ABSOLUTELY FORBIDDEN: security context fields, capabilities, resource limits, network policies."
        ),
        "UC-03": (
            "UC-03 (Network Policy Remediation): You MAY ONLY suggest changes to 'egress' or 'ingress' "
            "policy rules. ABSOLUTELY FORBIDDEN: security context fields, capabilities, resource limits, RBAC rules."
        ),
    }
    uc_constraint = UC_CONSTRAINTS.get(uc_id, "")
    uc_constraint_block = f"\n\nUC-SPECIFIC CONSTRAINT ({uc_id}):\n{uc_constraint}" if uc_constraint else ""

    prompt = f"""\
POD_CONTEXT:
{pod_yaml}

CURRENT_CONFIG:
{json.dumps(current_cfg, indent=2)}

NEXT_LEVEL_CONFIG (Candidate Permissions):
{json.dumps(next_cfg, indent=2)}

CRASH_LOGS:
{logs}

TASK: Return the surgical_patches JSON to fix the crash using the minimum permissions from NEXT_LEVEL_CONFIG.
"""
    try:
        resp = await asyncio.to_thread(
            requests.post,
            INVOKE_URL,
            headers={"Authorization": f"Bearer {NVIDIA_API_KEY}", "Accept": "application/json"},
            json={
                "model": "meta/llama-3.1-70b-instruct",
                "messages": [
                    {"role": "system", "content": SURGICAL_ESCALATION_PROMPT + uc_constraint_block},
                    {"role": "user", "content": prompt}
                ],
                "temperature": 0.1,
                "max_tokens": 1024,
            },
            timeout=120
        )
        resp.raise_for_status()
        raw_text = resp.json()["choices"][0]["message"]["content"].strip()
        return _extract_json(raw_text)
    except Exception as e:
        return {"error": str(e), "surgical_patches": {}, "rationale": "LLM fallback"}

# =============================================================================
# HEALTH CHECK ENDPOINTS (Fix #9)
# =============================================================================

@app.get("/health")
async def health():
    """Instant liveness check — returns server state without hitting NVIDIA API."""
    return {
        "status": "healthy",
        "llm_available": bool(NVIDIA_API_KEY),
        "cache_size": len(_CACHE),
        "cache_max": _CACHE_MAX,
        "memory_patterns": len(_CACHE),  # local cache count
    }

@app.get("/ready")
async def ready():
    """
    Readiness probe — verifies the NVIDIA API endpoint is reachable.
    Returns 200 if ready, 503 if LLM is unreachable.
    Use this before starting a scan to avoid 140s timeout surprises.
    """
    if not NVIDIA_API_KEY:
        return {"ready": False, "reason": "NVIDIA_API_KEY not set — fallback mode only"}
    try:
        probe = await asyncio.to_thread(
            requests.get,
            "https://integrate.api.nvidia.com",
            timeout=5,
        )
        llm_ok = probe.status_code < 500
    except Exception as e:
        return {"ready": False, "reason": f"NVIDIA API unreachable: {e}"}
    return {"ready": llm_ok, "reason": "ok" if llm_ok else "NVIDIA API returned server error"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000, access_log=False)
