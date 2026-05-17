import os
import sys
import time
import uuid
import datetime
import subprocess
import boto3
import argparse
import json
import contextlib
import io
from kubernetes import client, config
from boto3.dynamodb.conditions import Key, Attr
from remediation_analyzer import RemediationAnalyzer

AWS_REGION  = "ap-south-1"       
DRIFT_TABLE = "DriftEvents"       
RISK_TABLE  = "RiskRegister"      
NAMESPACES  = ["dev", "prod"]     
VERBOSE = os.getenv("DRIFT_GUARDIAN_VERBOSE", "").lower() in {"1", "true", "yes", "on"}

from botocore.config import Config
short_timeout_config = Config(connect_timeout=2, read_timeout=2, retries={'max_attempts': 0})

try:
    dynamodb = boto3.resource('dynamodb', region_name=AWS_REGION, config=short_timeout_config)
    drift_table = dynamodb.Table(DRIFT_TABLE)
    risk_table = dynamodb.Table(RISK_TABLE)
    # Test connection quickly
    drift_table.table_status
    print("  [OK] Connected to DynamoDB")
except Exception:
    print("  [!] WARNING: DynamoDB unreachable. Switching to in-memory MOCK mode.")
    class MockTable:
        def __init__(self, name): self.name = name
        def put_item(self, Item): pass
        def update_item(self, **kwargs): pass
        def scan(self, **kwargs): return {'Items': []}
        def query(self, **kwargs): return {'Items': []}
    drift_table = MockTable(DRIFT_TABLE)
    risk_table = MockTable(RISK_TABLE)

USE_CASES = [
    {'id': 'UC-01', 'module': 'uc_checks.uc01_privileged_pod', 'desc': 'CIS 5.2.1 - Container running with privileged mode'},
    {'id': 'UC-02', 'module': 'uc_checks.uc02_rbac_wildcard', 'desc': 'CIS 5.1.1 - Excessive RBAC permissions'},
    {'id': 'UC-03', 'module': 'uc_checks.uc03_network_policy', 'desc': 'CIS 5.3.2 - Enforce Network Policies'},
    {'id': 'UC-05', 'module': 'uc_checks.uc05_root_container', 'desc': 'CIS 5.2.6 - Container running as root'},
    {'id': 'UC-08', 'module': 'uc_checks.uc08_resource_limits', 'desc': 'No direct CIS mapping - Define CPU and memory limits'}
]

def log_drift(namespace, uc_id, desc, resource_name):
    drift_id = f"DRIFT-{namespace.upper()}-{str(uuid.uuid4())[:8].upper()}"
    timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
    
    # Check if there is an active exception
    has_active_exception = False
    try:
        response = risk_table.scan(
            FilterExpression=Attr('uc_id').eq(uc_id) & Attr('namespace').eq(namespace) & Attr('status').eq('ACTIVE')
        )
        items = response.get('Items', [])
        has_active_exception = len(items) > 0
    except Exception:
        if VERBOSE:
            print(f"  [!] DynamoDB timeout in log_drift — falling back to standard remediation")
        items = []
        has_active_exception = False
    
    # NEW: If exception is marked for rollback (expired), we IGNORE it and remediate
    if has_active_exception:
        exc = items[0]
        if exc.get('rollback_pending') is True:
            if VERBOSE:
                print(f"  [!] Exception {exc['exception_id']} has EXPIRED — triggering auto-remediation")
            status = "REMEDIATING"
        else:
            if VERBOSE:
                print(f"  Active exception found for {uc_id} ({exc['exception_id']}) — skipping")
            status = "EXCEPTED"
    else:
        status = "REMEDIATING"

    item = {
        'drift_id': drift_id,
        'namespace': namespace,
        'uc_id': uc_id,
        'description': desc,
        'resource_name': resource_name,
        'timestamp': timestamp,
        'status': status
    }
    
    try:
        drift_table.put_item(Item=item)
        if VERBOSE:
            print(f"  Snapshot + DriftEvent written: {drift_id}")
    except Exception as e:
        if VERBOSE:
            print(f"  Failed to write to DynamoDB: {e}")
        
    return drift_id, status

# Legacy direct remediation is deprecated in favor of sandbox-verified fixes.
# Use apply_verified_fix for controlled enforcement.

def apply_verified_fix(drift_id, namespace, resource_name, suggested_fix_json):
    print(f"  Applying verified fix for {drift_id}...")
    temp_file = None
    try:
        # 1. Parse the fix
        fix_data = json.loads(suggested_fix_json)
        fix_yaml = fix_data.get("yaml")
        if not fix_yaml:
            print("  No YAML fix found in data.")
            return

        # 2. Write to a unique temp file (Fix #3: prevents race conditions in --watch mode)
        import tempfile as _tempfile
        with _tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False, prefix=f'dg_fix_{drift_id}_') as f:
            f.write(fix_yaml)
            temp_file = f.name

        # 3. Apply via kubectl (Fix #2: shell=False prevents shell injection via namespace/filename)
        print(f"  [EXEC] kubectl replace --force -f {temp_file} -n {namespace}")
        result = subprocess.run(
            ["kubectl", "replace", "--force", "-f", temp_file, "-n", namespace],
            shell=False,
            capture_output=True,
            text=True
        )

        if result.returncode == 0:
            print(f"  [SUCCESS] Verified fix applied to {namespace}")
            # 4. Update status in DynamoDB
            drift_table.update_item(
                Key={'drift_id': drift_id},
                UpdateExpression="set #st = :s",
                ExpressionAttributeNames={"#st": "status"},
                ExpressionAttributeValues={":s": "REMEDIATED"}
            )
        else:
            print(f"  [ERROR] Failed to apply fix: {result.stderr}")

    except Exception as e:
        print(f"  [!] Error applying fix: {e}")
    finally:
        # Cleanup guaranteed even if an exception is raised (Fix #3 complement)
        if temp_file and os.path.exists(temp_file):
            os.remove(temp_file)

def check_pending_fixes():
    if VERBOSE:
        print("Checking for pending verified fixes...")
    try:
        response = drift_table.scan(
            FilterExpression=Attr('status').eq('APPLY_PENDING')
        )
        items = response.get('Items', [])
        for item in items:
            apply_verified_fix(item['drift_id'], item['namespace'], item['resource_name'], item['suggested_fix'])
    except Exception:
        if VERBOSE:
            print("  [!] DynamoDB timeout in check_pending_fixes — skipping")

def _run_consolidated(analyzer, ns, res_name, ucs, drift_ids):
    # REMOVED CAPTURE BLOCK: We need full visibility into the iterative remediation logic.
    return analyzer.run_consolidated_analysis(ns, res_name, ucs, drift_ids)

def run_scan(verbose=False, pod_filter=None, ns_filter=None):
    global VERBOSE
    VERBOSE = verbose or VERBOSE

    if pod_filter:
        print(f"\nDrift Guardian targeted scan: {ns_filter or '*'}/{pod_filter} - {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    else:
        print(f"\nDrift Guardian cluster scan - {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    try:
        config.load_kube_config(context="minikube")
    except Exception as e:
        print(f"kubernetes.config.config_exception: {e}")
        return

    import importlib    
    check_pending_fixes()

    # Initial audit data structure
    audit_results = {uc['id']: {"desc": uc['desc'], "dev": "[COMPLIANT]", "prod": "[COMPLIANT]"} for uc in USE_CASES}
    pending_remediations = []
    
    for ns in NAMESPACES:
        if ns_filter and ns != ns_filter:
            continue
        for uc in USE_CASES:
            try:
                mod = importlib.import_module(uc['module'])
                violations = mod.check(ns)
                if violations:
                    # Apply pod filter if provided
                    if pod_filter:
                        filtered_violations = []
                        for v in violations:
                            if " (via " in v:
                                v_res = v.split(' (')[0].split('/')[-1]
                            else:
                                v_res = v.split('/')[-1].split(' ')[0]
                            if v_res == pod_filter:
                                filtered_violations.append(v)
                        violations = filtered_violations
                    
                    if violations:
                        v_summary = ", ".join(violations)
                        if len(v_summary) > 20: v_summary = v_summary[:17] + "..."
                        audit_results[uc['id']][ns] = f"[DRIFT] {v_summary}"
                        pending_remediations.append({'ns': ns, 'uc': uc, 'violations': violations})
            except Exception as e:
                print(f"  Error checking {uc['id']} in {ns}: {e}")

    if VERBOSE:
        print("\nInitial compliance audit")
        print(f"{'UC_ID':<10} | {'DESCRIPTION':<40} | {'DEV STATUS':<25} | {'PROD STATUS'}")
        print("-" * 105)
        for uc_id, data in audit_results.items():
            print(f"{uc_id:<10} | {data['desc']:<40} | {data['dev']:<25} | {data['prod']}")

    # Export high-level audit for Dashboard
    try:
        with open("audit_results.json", "w") as f:
            json.dump(audit_results, f)
    except Exception as _audit_err:
        print(f"  [!] WARNING: Failed to write audit_results.json: {_audit_err}")

    # Export initial detections for live dashboard feedback
    initial_summary = []
    try:
        # Group detections by pod for a cleaner initial view
        pod_detections = {}
        for task in pending_remediations:
            ns = task['ns']
            for v in task['violations']:
                # Improved pod name extraction
                if " (via " in v:
                    res_name = v.split(' (')[0].split('/')[-1]
                else:
                    res_name = v.split('/')[-1].split(' ')[0]
                
                key = (ns, res_name)
                if key not in pod_detections:
                    pod_detections[key] = {"drifts": [], "violations": []}
                
                if task['uc']['id'] not in pod_detections[key]["drifts"]:
                    pod_detections[key]["drifts"].append(task['uc']['id'])
                if v not in pod_detections[key]["violations"]:
                    pod_detections[key]["violations"].append(v)

        for (ns, pod), data in pod_detections.items():
            initial_summary.append({
                "pod": pod,
                "ns": ns,
                "drifts": ", ".join(data["drifts"]),
                "remediation": "DETECTED",
                "risk": "WAITING",
                "score": 0,
                "initial_violations": data["violations"]
            })
            
        with open("scan_summary.json", "w") as f:
            json.dump(initial_summary, f)
    except Exception as e:
        print(f"  [!] WARNING: Failed to write initial scan_summary.json: {e}")

    # PHASE 2: Intelligent Discovery
    final_summary_data = initial_summary # Start with live detected list

    if pending_remediations:
        # Group tasks by (namespace, resource)
        remediation_groups = {}
        for task in pending_remediations:
            ns = task['ns']
            uc = task['uc']
            for v in task['violations']:
                if " (via " in v:
                    res_name = v.split(' (')[0].split('/')[-1]
                else:
                    res_name = v.split('/')[-1].split(' ')[0]

                key = (ns, res_name)
                if key not in remediation_groups:
                    remediation_groups[key] = {'ucs': [], 'drift_ids': [], 'display_name': res_name, '_uc_ids_added': set()}

                drift_id, status = log_drift(ns, uc['id'], uc['desc'], v)
                if status == "REMEDIATING":
                    # Deduplicate: each UC is processed once per pod, not once per violation string
                    if uc['id'] not in remediation_groups[key]['_uc_ids_added']:
                        remediation_groups[key]['ucs'].append(uc)
                        remediation_groups[key]['_uc_ids_added'].add(uc['id'])
                    remediation_groups[key]['drift_ids'].append(drift_id)

        active_groups = {k: g for k, g in remediation_groups.items() if g['ucs']}
        print(f"Detected drift in {len(active_groups)} resource(s).")
        for (ns, res_name), group in active_groups.items():
            print(f"\n{res_name}")
            for u in group['ucs']:
                formatted_desc = u['desc'].lower().replace(' - ', '- ')
                if formatted_desc.startswith('cis '):
                    formatted_desc = formatted_desc.replace('cis ', 'cis-', 1)
                print(f"{u['id'].replace('-', '')}({formatted_desc})")
        print("\nRemediation summary")

        # Process each group
        for (ns, res_name), group in active_groups.items():
            analyzer = RemediationAnalyzer()
            
            outcome = _run_consolidated(analyzer, ns, res_name, group['ucs'], group['drift_ids'])
            
            if outcome:
                # Find the existing entry in final_summary_data and update it
                for item in final_summary_data:
                    if item['pod'] == group['display_name'] and item['ns'] == ns:
                        item["remediation"] = outcome["remediation_status"]
                        item["risk"] = outcome["residual_risk"]
                        item["score"] = outcome["score"]
                        break

                # Update the export for live dashboard updates
                try:
                    with open("scan_summary.json", "w") as f:
                        json.dump(final_summary_data, f)
                except Exception as _write_err:
                    print(f"  [!] WARNING: Failed to update scan_summary.json: {_write_err}")

                conflict_status = outcome.get("conflict_status", "CLEAN")
                conflict_note = ""
                if conflict_status == "DEADLOCK":
                    conflict_note = f" - BLOCKED: {outcome.get('conflict_summary', 'manual review required')}"
                elif conflict_status == "WARNING":
                    conflict_note = f" - review: {outcome.get('conflict_summary', 'trade-off detected')}"

                print(
                    f"  - {ns}/{group['display_name']}: "
                    f"{outcome['remediation_status']} | {outcome['residual_risk']} | "
                    f"{outcome['score']}/100{conflict_note}"
                )

                # RemediationAnalyzer already handles dev-only auto-apply.

        # --- FINAL MASTER SUMMARY TABLE ---
        print(f"\nDone. Analyzed {len(final_summary_data)} resource(s). Use --verbose for sandbox trial details.\n")
    else:
        print("No drifts detected. Cluster is secure.")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--watch', action='store_true', help='Run every 15 minutes')
    parser.add_argument('--verbose', action='store_true', help='Show sandbox trials and detailed verdict reports')
    parser.add_argument('--pod', type=str, help='Filter scan to a single pod name')
    parser.add_argument('--namespace', type=str, help='Filter scan to a specific namespace')
    args = parser.parse_args()
    
    # Ensure playbook path is resolvable
    sys.path.append(os.path.dirname(os.path.abspath(__file__)))

    if args.watch:
        while True:
            run_scan(verbose=args.verbose)
            time.sleep(15 * 60)
    else:
        run_scan(verbose=args.verbose, pod_filter=args.pod, ns_filter=args.namespace)

if __name__ == "__main__":
    main()
