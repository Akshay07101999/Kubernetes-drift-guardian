"""
DRIFT GUARDIAN — AI-POWERED SANDBOX DEMO
=========================================
Demonstrates the two AI enhancements on a live dirty pod:

  Enhancement 2: AI Failure Diagnosis (/diagnose)
  Enhancement 4: Rich LLM Context in /suggest

Target pod: dirty-security-pod (nginx, privileged=true, runAsRoot, no resource limits)
Violations:  UC-01 (Privileged), UC-05 (Root Container), UC-08 (No Resource Limits)
"""

import sys, os, uuid, json, time
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from kubernetes import config as k8s_config
from sandbox_manager import SandboxManager
from compliance_guard import ComplianceGuard

# ─────────────────────────────────────────────────────────────────────────────
DEMO_POD     = "dirty-security-pod"
DEMO_NS      = "dev"
DEMO_UCS     = ["UC-01", "UC-05", "UC-08"]
LLM_URL      = "http://localhost:8000"
# ─────────────────────────────────────────────────────────────────────────────

import io, sys
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
def sep(char="=", width=80): print(char * width)
def hdr(title): sep(); print(f"  {title}"); sep()

def check_llm_server():
    try:
        import requests
        r = requests.get(f"{LLM_URL}/docs", timeout=3)
        return True
    except Exception:
        return False

def demo_diagnose_endpoint(sandbox: SandboxManager, pod):
    """Show the /diagnose endpoint live with a real failure scenario."""
    hdr("DEMO PART 1 — AI Failure Diagnosis (/diagnose endpoint)")

    # Simulate realistic crash logs for each failure type
    test_cases = [
        {
            "scenario": "nginx cannot write to its cache directory",
            "image":    "nginx:latest",
            "uc_id":    "UC-01",
            "logs":     "2026/04/30 nginx: [emerg] mkdir() \"/var/cache/nginx/client_temp\" failed (30: Read-only file system)\nnginx: [emerg] open() \"/var/run/nginx.pid\" failed (30: Read-only file system)"
        },
        {
            "scenario": "app cannot bind to port 80 (privileged port)",
            "image":    "python:3.11-slim",
            "uc_id":    "UC-01",
            "logs":     "OSError: [Errno 13] Permission denied\nError: listen EACCES: permission denied 0.0.0.0:80\nFailed to bind to port 80"
        },
        {
            "scenario": "app cannot resolve database hostname",
            "image":    "myapp:latest",
            "uc_id":    "UC-03",
            "logs":     "Error: getaddrinfo ENOTFOUND postgres-service\nconnect ECONNREFUSED: name resolution failure\nFatal: could not connect to database"
        }
    ]

    try:
        import requests
        for i, tc in enumerate(test_cases, 1):
            print(f"\n  Scenario {i}: {tc['scenario']}")
            print(f"  Image: {tc['image']}  |  UC: {tc['uc_id']}")
            print(f"  Logs (excerpt): {tc['logs'][:80]}...")

            payload = {
                "logs":           tc["logs"],
                "uc_id":          tc["uc_id"],
                "image":          tc["image"],
                "env_vars":       [],
                "declared_ports": [80],
            }
            resp = requests.post(f"{LLM_URL}/diagnose", json=payload, timeout=10)
            d = resp.json()

            print(f"  +-- AI DIAGNOSIS RESULT")
            print(f"  |  root_cause:    {d.get('root_cause')}")
            print(f"  |  confidence:    {d.get('confidence', 0):.0%}")
            print(f"  |  affected_path: {d.get('affected_path') or 'N/A'}")
            print(f"  |  patch_type:    {d.get('suggested_patch_type')}")
            print(f"  +-- explanation:  {d.get('human_readable')}")
            print()
    except Exception as e:
        print(f"\n  [!] LLM server not reachable: {e}")
        print("      Running local fallback diagnosis instead...\n")
        # Show fallback in action
        for tc in test_cases[:1]:
            ctx = {"images": [tc["image"]], "ports": [80], "env_vars": []}
            ok, diag = sandbox._analyze_failure(tc["logs"].lower(), uc_id=tc["uc_id"], pod_context=ctx)
            print(f"  Fallback diagnosis: is_fatal={not ok}, reason={diag}")


def demo_enrich_context(sandbox: SandboxManager, pod):
    """Show what pod_context looks like on the real dirty pod."""
    hdr("DEMO PART 2 — Rich Pod Context Extraction")

    ctx = sandbox._extract_pod_context(pod)
    print(f"\n  Pod: {pod.metadata.name} ({pod.metadata.namespace})")
    print(f"\n  Extracted context that goes into EVERY LLM call:")
    print(f"  +---------------------------------------------")
    print(f"  |  images:    {ctx['images']}")
    print(f"  |  ports:     {ctx['ports']}")
    print(f"  |  env_vars:  {ctx['env_vars'] if ctx['env_vars'] else '(none declared)'}")
    print(f"  +---------------------------------------------")

    print(f"\n  What the old /suggest payload looked like:")
    old_payload = {
        "logs":           "(container logs...)",
        "uc_id":          "UC-01",
        "error_reason":   "FILESYSTEM_READONLY",
        "failed_patches": []
    }
    for k, v in old_payload.items():
        print(f"    {k}: {v}")

    print(f"\n  What the NEW /suggest payload looks like:")
    new_payload = {
        "logs":                 "(container logs, max 2000 chars)",
        "uc_id":                "UC-01",
        "error_reason":         "FILESYSTEM_READONLY: nginx requires write access to /var/cache/nginx",
        "failed_patches":       [],
        "image":                ctx["images"][0] if ctx["images"] else "unknown",
        "declared_ports":       ctx["ports"],
        "env_vars":             ctx["env_vars"],
        "current_level_name":   "Level 0: Drop ALL caps, non-root",
        "current_level_config": {"readOnlyRootFilesystem": True, "runAsNonRoot": True},
        "ladder_remaining":     10
    }
    for k, v in new_payload.items():
        print(f"    {k}: {v}")


def demo_live_sandbox(sandbox: SandboxManager, pod):
    """Run one live sandbox trial against the dirty pod for UC-01."""
    hdr("DEMO PART 3 — Live AI-Assisted Sandbox Trial (UC-01)")

    print(f"\n  Running sandbox remediation for UC-01 on '{DEMO_POD}'...")
    print(f"  Watch for: [AI DIAGNOSIS] lines — these are NEW\n")
    sep("─")

    result = sandbox.run_iterative_remediation(DEMO_POD, DEMO_NS, "UC-01", base_pod=pod)

    sep("─")
    print(f"\n  RESULT SUMMARY")
    print(f"  Success:      {result.success}")
    print(f"  Level used:   {result.level_used}")
    print(f"  Total trials: {result.total_attempts}")
    print(f"  Health:       {result.probe_status}")

    if result.trial_log:
        print(f"\n  Trial log:")
        for entry in result.trial_log:
            prefix = "  [PASS]" if "PASSED" in entry else ("  [FAIL]" if "FAILED" in entry or "BLOCKED" in entry else "  [-->]")
            print(f"  {prefix} {entry}")

    if result.success and result.fix_yaml:
        print(f"\n  Generated fix YAML (first 8 lines):")
        sep("─")
        for line in result.fix_yaml.strip().split("\n")[:8]:
            print(f"    {line}")
        print(f"    ...")
        sep("-")


def main():
    print()
    hdr("DRIFT GUARDIAN: AI-POWERED SANDBOX DEMO")
    print(f"  Target: {DEMO_POD} in namespace '{DEMO_NS}'")
    print(f"  Violations being tested: {', '.join(DEMO_UCS)}")
    print(f"  AI Server: {LLM_URL}")

    llm_online = check_llm_server()
    print(f"\n  LLM Server status: {'ONLINE ✓' if llm_online else 'OFFLINE — fallback mode active'}")

    # Connect to cluster
    try:
        k8s_config.load_kube_config()
    except Exception as e:
        print(f"\n  [!] Cannot connect to Kubernetes: {e}")
        return

    sandbox = SandboxManager()

    # Load the actual dirty pod
    try:
        pod = sandbox.v1.read_namespaced_pod(DEMO_POD, DEMO_NS)
        print(f"  Pod status: {pod.status.phase}")
    except Exception as e:
        print(f"\n  [!] Pod '{DEMO_POD}' not found in '{DEMO_NS}': {e}")
        print(f"      Run: kubectl apply -f dirty-pod.yaml")
        return

    # Run three demo sections
    demo_diagnose_endpoint(sandbox, pod)
    demo_enrich_context(sandbox, pod)
    demo_live_sandbox(sandbox, pod)

    sep()
    print("  DEMO COMPLETE")
    sep()

if __name__ == "__main__":
    main()
