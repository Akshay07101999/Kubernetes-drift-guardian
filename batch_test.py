"""
Batch test runner: deploys 10 pods, runs the full Drift Guardian scan on each,
captures per-pod results, and writes a gap analysis report.
"""
import sys
import time
import json
import subprocess
import os
import yaml
from kubernetes import client, config
from sandbox_manager import SandboxManager
from remediation_analyzer import RemediationAnalyzer

# ── Config ────────────────────────────────────────────────────────────────────
NAMESPACE = "dev"
WAIT_READY_S = 60   # max seconds to wait for each pod to be Running
REPORT_FILE  = "batch_test_report.json"

TEST_PODS = [
    {"name": "test-pod-01", "scenario": "Privileged+Root nginx"},
    {"name": "test-pod-02", "scenario": "Python HTTP root, no limits"},
    {"name": "test-pod-03", "scenario": "Redis root + NET_ADMIN/SYS_ADMIN"},
    {"name": "test-pod-04", "scenario": "BusyBox sleep, root, no limits"},
    {"name": "test-pod-05", "scenario": "Alpine root + NET_RAW/NET_ADMIN"},
    {"name": "test-pod-06", "scenario": "Node.js privileged root"},
    {"name": "test-pod-07", "scenario": "Nginx root + hostPort"},
    {"name": "test-pod-08", "scenario": "BusyBox + ALL caps"},
    {"name": "test-pod-09", "scenario": "Memcached root, no limits"},
    {"name": "test-pod-10", "scenario": "Python hostPID + privileged"},
]

UCS = [
    {"id": "UC-01", "description": "Privileged Pod"},
    {"id": "UC-05", "description": "Root Container"},
    {"id": "UC-08", "description": "No Resource Limits"},
]

# ── Helpers ───────────────────────────────────────────────────────────────────

def deploy_pods():
    print("\n[BATCH] Deploying 10 test pods...")
    result = subprocess.run(
        ["kubectl", "apply", "-f", "test-pods-batch.yaml"],
        capture_output=True, text=True
    )
    print(result.stdout.strip())
    if result.returncode != 0:
        print(f"  WARN: {result.stderr.strip()}", file=sys.stderr)


def wait_for_pod(v1, pod_name, timeout=WAIT_READY_S):
    """Block until pod is Running or timeout."""
    start = time.time()
    while time.time() - start < timeout:
        try:
            pod = v1.read_namespaced_pod(pod_name, NAMESPACE)
            phase = pod.status.phase
            if phase == "Running":
                return True
            if phase in ("Failed", "Unknown"):
                return False
        except Exception:
            pass
        time.sleep(2)
    return False


def cleanup_pods(v1):
    print("\n[BATCH] Cleaning up test pods...")
    for p in TEST_PODS:
        try:
            v1.delete_namespaced_pod(p["name"], NAMESPACE, grace_period_seconds=0)
        except Exception:
            pass


# ── Main ──────────────────────────────────────────────────────────────────────

def deploy_single_pod(pod_idx: int):
    """Deploys just one specific pod from the batch yaml."""
    print(f"\n[BATCH] Deploying test-pod-{pod_idx:02d}...")
    
    # Extract just this pod from the yaml and apply it via stdin
    with open("test-pods-batch.yaml", "r") as f:
        docs = yaml.safe_load_all(f)
        for doc in docs:
            if doc and doc.get("metadata", {}).get("name") == f"test-pod-{pod_idx:02d}":
                pod_yaml = yaml.dump(doc)
                process = subprocess.Popen(
                    ["kubectl", "apply", "-f", "-"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
                )
                stdout, stderr = process.communicate(pod_yaml)
                if process.returncode != 0:
                    print(f"  WARN: {stderr.strip()}", file=sys.stderr)
                return True
    return False


def main():
    config.load_kube_config()
    v1 = client.CoreV1Api()
    sandbox = SandboxManager()
    analyzer = RemediationAnalyzer(sandbox)

    report = []
    W = 68

    for idx, pod_info in enumerate(TEST_PODS, 1):
        name     = pod_info["name"]
        scenario = pod_info["scenario"]

        print(f"\n{'='*W}")
        print(f"  [{idx:02d}/10] {name}  —  {scenario}")
        print(f"{'='*W}")

        # 1. Deploy
        deploy_single_pod(idx)
        
        # 2. Wait
        ready = wait_for_pod(v1, name)
        if not ready:
            print(f"  [SKIP] Pod not ready within {WAIT_READY_S}s — skipping")
            report.append({
                "pod": name, "scenario": scenario,
                "status": "POD_NOT_READY", "uc_results": {}
            })
            # Cleanup and continue
            try: v1.delete_namespaced_pod(name, NAMESPACE, grace_period_seconds=0)
            except: pass
            continue

        # 3. Test
        pod_record = {
            "pod": name,
            "scenario": scenario,
            "status": "TESTED",
            "uc_results": {},
        }

        t_pod_start = time.time()
        try:
            analyzer.run_consolidated_analysis(
                namespace=NAMESPACE,
                resource_name=name,
                ucs=UCS,
                drift_ids=[],
            )
        except Exception as exc:
            print(f"  [ERR] Analyzer exception: {exc}", file=sys.stderr)

        pod_record["elapsed_s"] = round(time.time() - t_pod_start, 1)
        report.append(pod_record)

        # 4. Teardown
        print(f"\n[BATCH] Tearing down {name}...")
        try:
            v1.delete_namespaced_pod(name, NAMESPACE, grace_period_seconds=0)
            # wait a few seconds for deletion to complete
            time.sleep(3)
        except Exception:
            pass

    # ── Write report ──────────────────────────────────────────────────────────
    with open(REPORT_FILE, "w") as f:
        json.dump(report, f, indent=2)
    print(f"\n[BATCH] Report saved to {REPORT_FILE}")
    print("[BATCH] Done.\n")


if __name__ == "__main__":
    main()
