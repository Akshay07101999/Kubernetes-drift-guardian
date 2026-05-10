"""
remediation_memory.py — Outcome-Based Learning for Drift Guardian

Every time the sandbox proves a fix works, we record it.
Future remediations for the same image+uc_id+error pattern get an instant
answer without touching the LLM at all.

This is the core difference between a rule-based system and a learning system:
  - Rule-based: same answer forever, written by humans
  - Learning:   answer improves with every verified outcome
"""

import json
import os
import re
import time
from pathlib import Path
from typing import Optional

# ---------------------------------------------------------------------------
# Storage — flat JSON file in the detection/ directory.
# In production this would be DynamoDB or Redis, but for POC a local file
# gives persistence across server restarts with zero dependencies.
# ---------------------------------------------------------------------------
_MEMORY_FILE = Path(__file__).parent / "remediation_memory.json"


def _load() -> dict:
    if _MEMORY_FILE.exists():
        try:
            return json.loads(_MEMORY_FILE.read_text())
        except Exception:
            pass
    return {}


def _save(data: dict):
    try:
        _MEMORY_FILE.write_text(json.dumps(data, indent=2))
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Key generation — maps a remediation scenario to a stable lookup key.
# We normalise the image name to its "family" (nginx, redis, python, etc.)
# so that `nginx:1.25` and `nginx:alpine` share the same memory entry.
# ---------------------------------------------------------------------------

def _image_family(image: str) -> str:
    """Extract the base image name without tag or registry."""
    name = image.split("/")[-1].split(":")[0].lower()
    # Normalise common variants
    aliases = {"py": "python", "node": "node", "nodejs": "node"}
    return aliases.get(name, name)


def _make_key(uc_id: str, image: str, error_reason: str, pod_fingerprint: Optional[dict] = None) -> str:
    import hashlib
    family = _image_family(image)
    # Normalise error reason: strip only timestamps and line numbers, NOT paths.
    # Stripping paths caused key collisions: "Permission denied: /var/log" and
    # "Permission denied: /etc/passwd" both became "PERMISSION DENIED: <PATH>",
    # but they need DIFFERENT fixes (different volume mounts).
    clean_error = re.sub(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[Z]?", "", error_reason.upper())
    clean_error = re.sub(r"\bline\s*\d+\b", "", clean_error, flags=re.IGNORECASE)
    clean_error = clean_error.strip()

    # Add a short hash of the raw error as a disambiguator.
    # This catches collisions that survive normalization (e.g., same code, different path).
    raw_hash = hashlib.md5(error_reason.upper().encode()).hexdigest()[:6]
    base_key = f"{uc_id}|{family}|{clean_error}|{raw_hash}"

    # Add fingerprint to key for production-critical attributes
    if pod_fingerprint:
        critical_attrs = [
            "has_hostpath_volumes",   # fixed: was 'has_hostpath' — field produced by _extract_security_profile
            "has_docker_socket",
            "has_privileged_container",  # fixed: was 'privileged_required'
            "has_host_network",           # fixed: was 'host_network'
            "declared_ports"
        ]
        fp_data = {k: pod_fingerprint.get(k) for k in critical_attrs}
        fp_hash = hashlib.md5(json.dumps(fp_data, sort_keys=True).encode()).hexdigest()[:8]
        return f"{base_key}:{fp_hash}"

    return base_key


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

class RemediationMemory:
    """
    Persistent outcome store.

    record_success() — called when sandbox confirms a fix works
    lookup()         — called before LLM to check if answer is already known
    stats()          — returns hit-rate metrics
    """

    def __init__(self):
        self._data = _load()
        self._hits = 0
        self._misses = 0
        self._image_meta = self._data.get("__image_meta", {})

    def record_success(
        self,
        uc_id: str,
        image: str,
        error_reason: str,
        level_used: int,
        patches: list,
        config: dict,
        pod_fingerprint: Optional[dict] = None,
    ):
        """
        Persist a verified fix. Called immediately after sandbox confirms
        the remediation worked.
        """
        key = _make_key(uc_id, image, error_reason, pod_fingerprint)
        entry = {
            "uc_id": uc_id,
            "image_family": _image_family(image),
            "error_pattern": error_reason,
            "level_used": level_used,
            "patches": patches,
            "config": config,          # BUG-08 FIX: store full config, not just name
            "config_name": config.get("name", ""),
            "times_used": self._data.get(key, {}).get("times_used", 0) + 1,
            "last_verified": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "timestamp": time.time()
        }
        self._data[key] = entry
        _save(self._data)

    def record_success_context(self, image: str, elapsed_time: float, active_patches: list):
        """Record global metadata about an image family (startup time, writable paths)."""
        family = _image_family(image)
        if family not in self._image_meta:
            self._image_meta[family] = {"avg_startup": 0, "verified_paths": [], "samples": 0}
        
        meta = self._image_meta[family]
        # Weighted average for startup time
        n = meta.get("samples", 0)
        curr_avg = meta.get("avg_startup", 0)
        meta["avg_startup"] = (curr_avg * n + elapsed_time) / (n + 1)
        meta["samples"] = n + 1

        # Collect volume paths
        for p in active_patches:
            if p.get("type") == "volume":
                path = p.get("mountPath") or p.get("mount_path")
                if path and path not in meta["verified_paths"]:
                    meta["verified_paths"].append(path)
        
        self._data["__image_meta"] = self._image_meta
        _save(self._data)

    def get_image_insights(self, image: str) -> dict:
        """Return learned metadata for an image family."""
        family = _image_family(image)
        return self._image_meta.get(family, {"avg_startup": 0, "verified_paths": []})

    def lookup(
        self,
        uc_id: str,
        image: str,
        error_reason: str,
        pod_fingerprint: Optional[dict] = None,
    ) -> Optional[dict]:
        """
        Check if we have a verified fix for this scenario.
        Returns the entry dict, or None if unseen.

        A hit means we skip the LLM entirely and jump straight to the
        proven level — same quality as the LLM, zero latency.
        """
        key = _make_key(uc_id, image, error_reason, pod_fingerprint)
        result = self._data.get(key)

        if result:
            # ── MEMORY AGING & TTL ──────────────────────────────────────────
            # After 7 days we mark the record as needing re-validation instead
            # of discarding it. The fix is still a useful starting point \u2014
            # the sandbox re-verifies it before applying. Only a confirmed
            # sandbox failure should trigger a fresh AI analysis.
            ttl_seconds = 7 * 24 * 3600
            age = time.time() - result.get("timestamp", 0)

            if age > ttl_seconds and not result.get("needs_revalidation"):
                print(f"      > [MEMORY-AGED] Record is {age/3600:.1f}h old. Flagging for re-validation (not discarding).")
                result["needs_revalidation"] = True
                self._data[key] = result
                _save(self._data)

            if result.get("needs_revalidation"):
                print(f"      > [MEMORY-STALE] Using aged fix as starting point — sandbox will re-verify.")

            self._hits += 1
            return result
        self._misses += 1
        return None


    def stats(self) -> dict:
        total = self._hits + self._misses
        return {
            "total_queries": total,
            "cache_hits": self._hits,
            "cache_misses": self._misses,
            "hit_rate": f"{(self._hits / total * 100):.1f}%" if total > 0 else "N/A",
            "known_patterns": len(self._data),
        }

    def all_patterns(self) -> list:
        """Return human-readable list of all known fix patterns."""
        return [
            {
                "pattern": k,
                "level": v["level_used"],
                "config": v["config_name"],
                "times_used": v["times_used"],
                "last_verified": v["last_verified"],
            }
            for k, v in sorted(
                self._data.items(), key=lambda x: x[1]["times_used"], reverse=True
            )
        ]

    def record_failure(self, uc_id: str, image: str, caps_tried: list, reason: str):
        """
        Persist a known-bad capability combination.
        After 2+ confirmed failures with the same cap set, we mark it as useless
        and skip it in future ladder walks — avoiding retry waste.
        """
        family = _image_family(image)
        fail_key = f"__fail__{uc_id}|{family}"
        entry = self._data.get(fail_key, {"failures": []})
        cap_sig = "|".join(sorted(caps_tried))
        existing = next((f for f in entry["failures"] if f["caps"] == cap_sig), None)
        if existing:
            existing["count"] = existing.get("count", 1) + 1
            existing["last_seen"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        else:
            entry["failures"].append({
                "caps": cap_sig,
                "reason": reason[:120],
                "count": 1,
                "last_seen": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            })
        # Keep only top 20 failure signatures per image to bound file size
        entry["failures"] = sorted(entry["failures"], key=lambda x: x["count"], reverse=True)[:20]
        self._data[fail_key] = entry
        _save(self._data)

    def is_known_bad(self, uc_id: str, image: str, caps_trying: list, min_failures: int = 2) -> bool:
        """
        Return True if this exact capability combination has failed min_failures+ times
        for this image. Callers should skip this combination.
        """
        family = _image_family(image)
        fail_key = f"__fail__{uc_id}|{family}"
        entry = self._data.get(fail_key, {})
        cap_sig = "|".join(sorted(caps_trying))
        existing = next((f for f in entry.get("failures", []) if f["caps"] == cap_sig), None)
        return existing is not None and existing.get("count", 0) >= min_failures



# Module-level singleton
_memory = RemediationMemory()
