import sys
import uuid
from remediation_analyzer import RemediationAnalyzer

def run_single(pod_name, namespace="prod"):
    print(f"\n[TARGETED-SCAN] Analyzing: {namespace}/{pod_name}")
    
    ucs = [
        {'id': 'UC-01', 'module': 'uc_checks.uc01_privileged', 'desc': 'Privileged Mode'},
        {'id': 'UC-02', 'module': 'uc_checks.uc02_rbac', 'desc': 'Permissive RBAC'},
        {'id': 'UC-03', 'module': 'uc_checks.uc03_netpol', 'desc': 'NetPol Missing'},
        {'id': 'UC-05', 'module': 'uc_checks.uc05_root', 'desc': 'Root User'},
        {'id': 'UC-08', 'module': 'uc_checks.uc08_resources', 'desc': 'Resource Limits'}
    ]
    
    drift_ids = [f"TEST-{str(uuid.uuid4())[:8].upper()}" for _ in ucs]
    
    analyzer = RemediationAnalyzer()
    
    # We use run_consolidated_analysis to get the full multi-UC hardening
    try:
        analyzer.run_consolidated_analysis(namespace, pod_name, ucs, drift_ids)
    except Exception as e:
        print(f"\n[!] Error: {e}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python run_target.py <pod_name> [namespace]")
    else:
        pod = sys.argv[1]
        ns = sys.argv[2] if len(sys.argv) > 2 else "dev"
        run_single(pod, ns)
