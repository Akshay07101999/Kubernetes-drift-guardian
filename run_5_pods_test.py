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
WAIT_READY_S = 60
REPORT_FILE  = "test_5_pods_report.json"
YAML_FILE = "test-pods-5-combinations.yaml"

TEST_PODS = [
    {"name": "pod-combo-01", "scenario": "Privileged + Root"},
    {"name": "pod-combo-02", "scenario": "Capabilities (NET_ADMIN, SYS_TIME) + Root"},
    {"name": "pod-combo-03", "scenario": "HostPID + HostNetwork + Privileged"},
    {"name": "pod-combo-04", "scenario": "Root + No Resource Limits"},
    {"name": "pod-combo-05", "scenario": "AllowPrivilegeEscalation + Root"},
]

UCS = [
    {"id": "UC-01", "description": "Privileged Pod"},
    {"id": "UC-05", "description": "Root Container"},
    {"id": "UC-08", "description": "No Resource Limits"},
]

def wait_for_pod(v1, pod_name, timeout=WAIT_READY_S):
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

def deploy_single_pod(pod_name: str):
    print(f"\n[TEST] Deploying {pod_name}...")
    with open(YAML_FILE, "r") as f:
        docs = yaml.safe_load_all(f)
        for doc in docs:
            if doc and doc.get("metadata", {}).get("name") == pod_name:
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
        print(f"  [{idx:05d}/5] {name}  —  {scenario}")
        print(f"{'='*W}")

        # 1. Deploy
        deploy_single_pod(name)
        
        # 2. Wait
        ready = wait_for_pod(v1, name)
        if not ready:
            print(f"  [SKIP] Pod not ready within {WAIT_READY_S}s — skipping")
            report.append({
                "pod": name, "scenario": scenario,
                "status": "POD_NOT_READY", "uc_results": {}
            })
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
            # Running analysis
            print(f"  [RUN] Running analysis for {name}...")
            result = analyzer.run_consolidated_analysis(
                namespace=NAMESPACE,
                resource_name=name,
                ucs=UCS,
                drift_ids=[],
            )
            pod_record.update(result)
        except Exception as exc:
            print(f"  [ERR] Analyzer exception: {exc}", file=sys.stderr)
            pod_record["status"] = f"ERROR: {str(exc)}"

        pod_record["elapsed_s"] = round(time.time() - t_pod_start, 1)
        report.append(pod_record)

        # 4. Teardown
        print(f"\n[TEST] Tearing down {name}...")
        try:
            v1.delete_namespaced_pod(name, NAMESPACE, grace_period_seconds=0)
            time.sleep(2)
        except Exception:
            pass

    # ── Write report ──────────────────────────────────────────────────────────
    with open(REPORT_FILE, "w") as f:
        json.dump(report, f, indent=2)
    print(f"\n[TEST] Report saved to {REPORT_FILE}")
    print("[TEST] Done.\n")

if __name__ == "__main__":
    main()
