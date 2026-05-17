import subprocess
import time
import os
import uuid
from remediation_analyzer import RemediationAnalyzer

def run_compliance_demo():
    print("\n" + "="*80)
    print(" DRIFT GUARDIAN: 100% CIS COMPLIANCE ENFORCEMENT DEMO")
    print("="*80)

    # 1. Setup: Apply the compliance test manifest
    manifest_path = r"d:\Antigravity\drift-guardian\detection\compliance_demo.yaml"
    print(f"\n[PHASE 1] Deploying drift scenario from {manifest_path}...")
    
    try:
        subprocess.run(f"kubectl apply -f {manifest_path}", shell=True, check=True)
        print("  [SUCCESS] Drift scenario deployed to 'prod' namespace.")
    except Exception as e:
        print(f"  [ERROR] Failed to deploy manifest: {e}")
        return

    # Let Kubernetes initialize
    print("\n[WAIT] Allowing 5 seconds for cluster initialization...")
    time.sleep(5)

    # 2. Remediation: Run Consolidated Analysis for the 5 core UCs
    print("\n[PHASE 2] Starting Compliance-First Audit & Remediation...")
    
    resource_name = "compliant-demo-app"
    namespace = "prod"
    
    # Strictly the 5 Use Cases
    ucs = [
        {'id': 'UC-01', 'desc': 'Privileged Mode Violation (CIS 5.2.1)'},
        {'id': 'UC-05', 'desc': 'Root User Violation (CIS 5.2.6)'},
        {'id': 'UC-08', 'desc': 'Resource Limits Missing (CIS 5.6.1)'},
        {'id': 'UC-02', 'desc': 'Overly Permissive RBAC (CIS 5.1.x)'},
        {'id': 'UC-03', 'desc': 'Missing Default Deny Policy (CIS 5.3.x)'}
    ]
    
    drift_ids = [f"COMPLIANCE-FIX-{str(uuid.uuid4())[:8].upper()}" for _ in ucs]
    
    analyzer = RemediationAnalyzer()
    
    try:
        # This will run the iterative remediation with the new compliance-first logic
        analyzer.run_consolidated_analysis(namespace, resource_name, ucs, drift_ids)
    except Exception as e:
        print(f"\n[!] Remediation Error: {e}")

if __name__ == "__main__":
    run_compliance_demo()
