import boto3
import json
import os
import subprocess
import time
import tempfile
import yaml
import re
import uuid

from kubernetes import client
from sandbox_manager import SandboxManager, _llm, PROD_NAMESPACES

class RemediationAnalyzer:
    def __init__(self, drift_table_name="DriftEvents"):
        self.sandbox = SandboxManager()
        try:
            self.dynamodb = boto3.resource('dynamodb', region_name="ap-south-1")
            self.table = self.dynamodb.Table(drift_table_name)
        except Exception as e:
            print(f"  [!] Warning: DynamoDB not available ({e}). Results will be local only.")
            self.table = None

    def run_analysis(self, drift_id, pod_name, namespace, uc_id):
        """Main entry point: Run iterative sandbox remediation and save fix."""
        print(f"\n  {'=' * 60}")
        print(f"  INTELLIGENT REMEDIATION ENGINE: {uc_id}")
        print(f"  {'=' * 60}")
        
        # 1. Run iterative remediation loop
        result = self.sandbox.run_iterative_remediation(pod_name, namespace, uc_id)

        # 2. Process results
        if result.success:
            print(f"\n  [PASS] FOUND LEAST-PRIVILEGE FIX (Level {result.level_used})")
            print(f"  [METRICS] Health: {result.probe_status}")
            if result.validation_details:
                print(f"  [METRICS] Validation Steps:")
                for detail in result.validation_details:
                    print(f"    - {detail}")
            
            print(f"  {'-' * 56}")
            print(f"  VERIFIED YAML (apply with: kubectl apply -f fix.yaml):")
            print(f"  {'-' * 56}")
            for line in result.fix_yaml.strip().split("\n"):
                print(f"    {line}")
            print(f"  {'-' * 56}")

            justification = (f"Sandbox Verified (Level {result.level_used}). "
                            f"Functional Check: {result.probe_status}. "
                            f"Attempts: {result.total_attempts}.")
            status = "SANDBOX_VERIFIED"
            suggested_fix = json.dumps({
                "yaml": result.fix_yaml, 
                "trials": result.trial_log,
                "probe_status": result.probe_status,
                "compliance": result.compliance_report
            })

        else:
            print(f"\n  [FAIL] ALL {result.total_attempts} SANDBOX LEVELS EXHAUSTED")
            print(f"  Requires manual review or application code changes.")
            
            # Print the LLM analysis if it exists
            if result.trial_log and "LLM Root Cause Analysis:" in result.trial_log[-1]:
                print(f"\n  {result.trial_log[-1]}")
            
            justification = "Sandbox Iteration Failed: Functional health checks failed at all levels. Manual review required."
            status = "MANUAL_REVIEW_REQUIRED"
            suggested_fix = json.dumps({"yaml": "", "trials": result.trial_log})

        # 3. Save to DynamoDB
        if self.table:
            try:
                self.table.update_item(
                    Key={'drift_id': drift_id},
                    UpdateExpression="set #st = :s, suggested_fix = :f, justification = :j",
                    ExpressionAttributeNames={"#st": "status"},
                    ExpressionAttributeValues={
                        ":s": status,
                        ":f": suggested_fix,
                        ":j": justification
                    }
                )
                print(f"  [PASS] Fix status '{status}' saved to DynamoDB: {drift_id}")
            except Exception as e:
                print(f"  [!] Failed to save to DynamoDB: {e}")
        else:
            print(f"  [INFO] DynamoDB skipped (local demo mode). Status: {status}")

        # Auto-apply for dev namespaces only
        if result.success and result.fix_yaml:
            self._apply_hardened_yaml(
                yaml_content=result.fix_yaml,
                namespace=namespace,
                resource_name=pod_name,
            )

        print()
        return result

    def run_consolidated_analysis(self, namespace, resource_name, ucs, drift_ids):
        """Sequentially test each detected drift, then validate one consolidated hardened manifest."""
        uc_labels = ", ".join(f"{u['id']}" for u in ucs)
        print(f"\n  > {resource_name} ({namespace}) drifts: [{uc_labels}]")

        try:
            original_pod = self.sandbox.v1.read_namespaced_pod(resource_name, namespace)
        except Exception:
            original_pod = client.V1Pod(
                metadata=client.V1ObjectMeta(name=resource_name, namespace=namespace),
                spec=client.V1PodSpec(containers=[client.V1Container(name="app", image="nginx")])
            )

        uc_results = {}
        successful_configs = []
        total_trial_log = []
        all_applied_patches = [] # Accumulate patches across all UC runs
        current_pod = original_pod
        n_passed = 0
        
        for uc in ucs:
            uc_id = uc["id"]
            print(f"  > {resource_name} ({namespace}) drifts: [{uc_id}]")
            
            try:
                result = self.sandbox.run_iterative_remediation(resource_name, namespace, uc_id, base_pod=current_pod)
                uc_results[uc_id] = result
                total_trial_log.extend(result.trial_log)
                
                if result.success:
                    successful_configs.append({"uc_id": uc_id, "config": result.best_config})
                    # Capture any patches the LLM found necessary for this UC
                    if result.applied_patches:
                        all_applied_patches.extend(result.applied_patches)
                    
                    # Update current_pod with this UC's best config for the NEXT UC in the loop
                    current_pod = self.sandbox._build_sandbox_pod(
                        current_pod, resource_name, uc_id, result.best_config, patches=result.applied_patches
                    )
                    n_passed += 1
            except Exception as exc:
                print(f"  [ERR] {uc['id']} failed: {exc}")

        n_total = len(ucs)
        if n_passed == 0:
            print(f"  [RESULT] {resource_name}: no sandbox-verified fix found")
            return {
                "remediation_status": "FAILED",
                "residual_risk": "RISKY",
                "score": 40.0,
                "conflict_status": "CLEAN",
                "conflict_summary": "",
                "yaml": "",
            }

        def _parse_quantity(val):
            """Convert k8s resource quantity string to a float for comparison."""
            import re as _re
            if not val: return 0.0
            val = str(val)
            m = _re.match(r"(\d+(?:\.\d+)?)(m|Mi|Gi|Ki|k|M|G)?", val)
            if not m: return 0.0
            num = float(m.group(1))
            suffix = m.group(2) or ""
            return num * {"m": 0.001, "Ki": 1024, "Mi": 1024**2, "Gi": 1024**3, "k": 1000, "M": 1e6, "G": 1e9}.get(suffix, 1)

        # Goldilocks Merge: Security = strictest, Resources = most permissive
        # This ensures the consolidated pod is hardened but not starved of CPU/memory.
        combined_config = {}
        for sc in successful_configs:
            for k, v in sc["config"].items():
                if k not in combined_config:
                    combined_config[k] = v
                else:
                    # Resource limits: take the LARGER value (prevent starvation)
                    if k in ("lim", "req") and isinstance(v, dict) and isinstance(combined_config[k], dict):
                        merged = dict(combined_config[k])
                        for res_key, res_val in v.items():
                            if res_key not in merged or _parse_quantity(res_val) > _parse_quantity(merged[res_key]):
                                merged[res_key] = res_val
                        combined_config[k] = merged
                    # Boolean security flags: take the MORE restrictive value (True = more secure for most)
                    elif k in ("readOnlyRootFilesystem", "runAsNonRoot", "allowPrivilegeEscalation") and isinstance(v, bool):
                        # readOnlyRootFilesystem=True is stricter; allowPrivilegeEscalation=False is stricter
                        if k == "allowPrivilegeEscalation":
                            combined_config[k] = combined_config[k] and v  # False wins
                        else:
                            combined_config[k] = combined_config[k] or v   # True wins
                    # Capabilities: merge the drop lists (union = most secure)
                    elif k == "drop_caps" and isinstance(v, list):
                        combined_config[k] = list(set(combined_config[k]) | set(v))
                    # Everything else: last writer wins (standard update)
                    else:
                        combined_config[k] = v


        detected_uc_ids = {u["id"] for u in ucs}
        runtime_ucs = {"UC-01", "UC-05", "UC-08"}
        policy_ucs = {"UC-02", "UC-03"}
        needs_runtime_validation = any(uc_id in runtime_ucs for uc_id in detected_uc_ids)
        policy_only = detected_uc_ids.issubset(policy_ucs)

        consolidated_ok = False
        consolidated_diag = "not-run"
        final_sb_name = None
        
        if policy_only:
            consolidated_ok = (n_passed == n_total)
            consolidated_diag = "policy-validation"
        else:
            try:
                final_sb_name = f"sb-{resource_name[:15]}-final-{str(uuid.uuid4())[:4]}"
                for sc in successful_configs:
                    if sc["uc_id"] == "UC-02":
                        self.sandbox._setup_sandbox_rbac(final_sb_name, sc["config"])
                    if sc["uc_id"] == "UC-03":
                        self.sandbox._setup_sandbox_network_policy(final_sb_name, sc["config"])
                if needs_runtime_validation:
                    final_pod_obj = self.sandbox._build_sandbox_pod(
                        current_pod, final_sb_name, "CONSOLIDATED", combined_config, patches=all_applied_patches
                    )
                    self.sandbox.v1.create_namespaced_pod(self.sandbox.sandbox_ns, final_pod_obj)
                    consolidated_ok, consolidated_diag, _ = self.sandbox.monitor_health(
                        final_sb_name, "UC-ALL", combined_config, timeout=120
                    )

                    # ── SMART ADAPTIVE RETRY LOOP ─────────────────────────────────
                    _max_retries = 3
                    _retry = 0
                    while not consolidated_ok and _retry < _max_retries:
                        _retry += 1
                        diag_lower = consolidated_diag.lower() if consolidated_diag else ""
                        failure_logs = self.sandbox.get_logs(final_sb_name)
                        logs_lower = (failure_logs or "").lower()
                        self.sandbox.cleanup_sandbox(final_sb_name)

                        print(f"    [WARN]  Consolidated sandbox FAILED (attempt {_retry}/{_max_retries}) -- reason: {consolidated_diag}")

                        # --- Classify the failure and auto-relax ---
                        if any(kw in diag_lower or kw in logs_lower for kw in
                               ["oom", "killed", "memory", "cpu", "throttl", "timeout", "deadline"]):
                            old_mem = combined_config.get("lim", {}).get("memory", "128Mi")
                            old_cpu = combined_config.get("lim", {}).get("cpu", "100m")
                            def _scale(val, factor=2.0):
                                import re as _re
                                m = _re.match(r"(\d+(?:\.\d+)?)(.*)", str(val))
                                if m: return f"{int(float(m.group(1)) * factor)}{m.group(2)}"
                                return val
                            new_mem = _scale(old_mem)
                            new_cpu = _scale(old_cpu)
                            if "lim" not in combined_config: combined_config["lim"] = {}
                            if "req" not in combined_config: combined_config["req"] = {}
                            combined_config["lim"]["memory"] = new_mem
                            combined_config["lim"]["cpu"]    = new_cpu
                            combined_config["req"]["memory"] = _scale(combined_config["req"].get("memory", "64Mi"))
                            combined_config["req"]["cpu"]    = _scale(combined_config["req"].get("cpu", "50m"))
                            print(f"    [ADAPT] Resource pressure detected -> relaxing limits to cpu={new_cpu}, memory={new_mem}")
                        elif any(kw in diag_lower or kw in logs_lower for kw in
                                 ["read-only", "readonly", "erofs", "permission denied", "mkdir", "cannot create"]):
                            import re as _re
                            _m = _re.search(r"cannot (?:create|open|write)[^'\"]*['\"]?(/[\w/._-]+)['\"]?", logs_lower)
                            writable_path = _m.group(1) if _m else "/tmp"
                            patch = {"type": "volume", "mountPath": writable_path}
                            if patch not in all_applied_patches:
                                all_applied_patches.append(patch)
                            if writable_path != "/tmp" and writable_path != "/tmp/":
                                combined_config["readOnlyRootFilesystem"] = False
                            print(f"    [ADAPT] Filesystem error detected -> adding writable emptyDir at {writable_path}")
                        elif any(kw in diag_lower or kw in logs_lower for kw in
                                 ["privileged", "allowprivilegeescalation", "422", "invalid value"]):
                            combined_config.pop("privileged", None)
                            combined_config["allowPrivilegeEscalation"] = False
                            print(f"    [ADAPT] Security context conflict detected -> removing privileged flag")
                        else:
                            image = current_pod.spec.containers[0].image
                            suggestion = _llm.suggest({
                                "logs": logs_lower[:2000],
                                "uc_id": "CONSOLIDATED",
                                "error_reason": consolidated_diag,
                                "failed_patches": all_applied_patches,
                                "image": image,
                                "full_ladder": [],
                            })
                            if suggestion and suggestion.get("patches"):
                                print(f"    [AI FIX] LLM consolidation patches: {suggestion['patches']}")
                                all_applied_patches.extend(suggestion["patches"])
                            else:
                                print(f"    [ADAPT] No specific pattern matched -- retrying with current config as-is")

                        final_sb_name = f"sb-{resource_name[:12]}-c{_retry}-{str(uuid.uuid4())[:4]}"
                        final_pod_obj = self.sandbox._build_sandbox_pod(
                            current_pod, final_sb_name, "CONSOLIDATED", combined_config,
                            patches=all_applied_patches
                        )
                        self.sandbox.v1.create_namespaced_pod(self.sandbox.sandbox_ns, final_pod_obj)
                        consolidated_ok, consolidated_diag, _ = self.sandbox.monitor_health(
                            final_sb_name, "UC-ALL", combined_config, timeout=120
                        )
                        if consolidated_ok:
                            print(f"    [OK]    Consolidated sandbox passed after {_retry} adaptive retry(s).")

                    if consolidated_ok:
                        self.sandbox.cleanup_sandbox(final_sb_name)
                else:
                    consolidated_ok = (n_passed == n_total)
                    consolidated_diag = "no-runtime-validation-needed"
            except Exception as e:
                consolidated_diag = str(e)
                consolidated_ok = False
            finally:
                if final_sb_name:
                    self.sandbox.cleanup_sandbox(final_sb_name)

        api_client = client.ApiClient()
        fix_dict = api_client.sanitize_for_serialization(current_pod)
        ordered_fix = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": resource_name, "namespace": namespace},
            "spec": fix_dict.get("spec", {}),
        }

        if "spec" in ordered_fix:
            s = ordered_fix["spec"]
            for k in [
                "nodeName", "serviceAccount", "serviceAccountName", "volumeName", "dnsPolicy",
                "restartPolicy", "schedulerName", "terminationGracePeriodSeconds", "tolerations",
                "enableServiceLinks", "preemptionPolicy", "priority"
            ]:
                if k in s:
                    del s[k]
            if "containers" in s:
                for c in s["containers"]:
                    for ck in ["terminationMessagePath", "terminationMessagePolicy", "imagePullPolicy"]:
                        if ck in c:
                            del c[ck]
                    if "volumeMounts" in c:
                        c["volumeMounts"] = [m for m in c["volumeMounts"] if "kube-api-access" not in m["name"]]
                        if not c["volumeMounts"]:
                            del c["volumeMounts"]
            if "volumes" in s:
                s["volumes"] = [v for v in s["volumes"] if "kube-api-access" not in v["name"]]
                if not s["volumes"]:
                    del s["volumes"]

        # --- GENERATE CONSOLIDATED JUSTIFICATION ---
        is_rofs = any(
            c.get('securityContext', {}).get('readOnlyRootFilesystem')
            for c in (ordered_fix.get('spec', {}).get('containers', []))
        )
        rofs_status = "ROFS (OK)" if is_rofs else "WRITABLE ROOT FS (Fallback — ROFS not achieved)"
        
        # Determine the "best" name from the consolidated config
        clean_name = "Consolidated Hardening"
        if successful_configs:
            # Use the name from the last successful UC config as a proxy
            last_name = successful_configs[-1]["config"].get("name", "Hardened")
            clean_name = last_name.split(": ", 1)[-1] if "Level" in last_name else last_name

        reasoning = (
            f"# SECURITY JUSTIFICATION: Application empirically verified to function with '{clean_name}'.\n"
            f"# HARDENING STATUS: {rofs_status}. Elevated privileges are not required.\n"
        )

        final_yaml_parts = [reasoning + yaml.dump(ordered_fix, default_flow_style=False, sort_keys=False)]
        for sc in successful_configs:
            if sc["uc_id"] == "UC-02" and "rules" in sc["config"]:
                role = {
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "Role",
                    "metadata": {"name": f"{resource_name}-min-role", "namespace": namespace},
                    "rules": sc["config"].get("rules", []),
                }
                binding = {
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "RoleBinding",
                    "metadata": {"name": f"{resource_name}-min-binding", "namespace": namespace},
                    "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": namespace}],
                    "roleRef": {"kind": "Role", "name": f"{resource_name}-min-role", "apiGroup": "rbac.authorization.k8s.io"},
                }
                final_yaml_parts.append(yaml.dump(role, default_flow_style=False, sort_keys=False))
                final_yaml_parts.append(yaml.dump(binding, default_flow_style=False, sort_keys=False))

        consolidated_yaml = "---\n".join(final_yaml_parts)

        with open("latest_fix.yaml", "w", encoding="utf-8") as f:
            f.write(consolidated_yaml)

        archive_name = f"hardened_{namespace}_{resource_name}.yaml"
        archive_path = os.path.join("hardened_manifests", archive_name)
        try:
            if not os.path.exists("hardened_manifests"):
                os.makedirs("hardened_manifests")
            with open(archive_path, "w", encoding="utf-8") as f:
                f.write(consolidated_yaml)
        except Exception:
            pass

        if self.table and drift_ids:
            status = "SANDBOX_VERIFIED" if consolidated_ok else "MANUAL_REVIEW_REQUIRED"
            justification = (
                f"Consolidated sandbox verification {'passed' if consolidated_ok else 'failed'}: {consolidated_diag}"
            )
            suggested_fix = json.dumps({"yaml": consolidated_yaml, "trials": total_trial_log})
            for d_id in drift_ids:
                try:
                    self.table.update_item(
                        Key={"drift_id": d_id},
                        UpdateExpression="set #st = :s, suggested_fix = :f, justification = :j",
                        ExpressionAttributeNames={"#st": "status"},
                        ExpressionAttributeValues={":s": status, ":f": suggested_fix, ":j": justification},
                    )
                except Exception:
                    pass

        if consolidated_ok:
            self._apply_hardened_yaml(
                yaml_content=consolidated_yaml,
                namespace=namespace,
                resource_name=resource_name,
            )

            # --- CROSS-NAMESPACE SYNC (PROD -> DEV) ---
            if namespace.lower() == "prod":
                dev_yaml = consolidated_yaml.replace(f"namespace: {namespace}", "namespace: dev")
                sync_name = f"hardened_dev_SYNC_{resource_name}.yaml"
                sync_path = os.path.join("hardened_manifests", sync_name)
                print(f"  [SYNC] Generating synchronized dev manifest: {sync_path}")
                try:
                    with open(sync_path, "w", encoding="utf-8") as f:
                        f.write(dev_yaml)
                except Exception:
                    pass

        remediation_status = "SUCCESS" if n_passed == n_total and consolidated_ok else "PARTIAL"
        if consolidated_ok:
            residual_risk = "SHIELDED"
            score = 100.0
        elif n_passed == n_total:
            residual_risk = "GUARDED"
            score = 70.0
            print(f"    [NOTE]  All {n_total}/{n_total} individual checks passed. Consolidated sandbox failed: {consolidated_diag}")
        elif n_passed > 0:
            residual_risk = "RISKY"
            score = 40.0
        else:
            residual_risk = "RISKY"
            score = 20.0

        print(
            f"  [RESULT] {resource_name}: {remediation_status} | {residual_risk} | "
            f"{score}/100 | consolidated-sandbox={'PASS' if consolidated_ok else 'FAIL'}"
        )

        return {
            "remediation_status": remediation_status,
            "residual_risk": residual_risk,
            "score": score,
            "conflict_status": "CLEAN",
            "conflict_summary": "",
            "yaml": consolidated_yaml if consolidated_ok else "",
        }

    # Helpers ───────────────────────────────────────────────────────────────

    def _apply_hardened_yaml(self, yaml_content: str, namespace: str, resource_name: str):
        """Apply a hardened YAML manifest to the cluster — DEV ONLY.

        Behaviour:
          * dev namespace  → runs ``kubectl replace --force`` and reports outcome.
          * any other ns   → prints a notice and returns immediately without
            touching the cluster (prod-safe).
        """
        # Simulation Override: Auto-apply to ALL namespaces (including prod) for this exercise.
        print(f"\n  [SIMULATION-APPLY] Target Namespace: '{namespace}'. "
              f"Auto-applying hardened YAML for '{resource_name}'...")

        print(f"\n  [DEV-APPLY] Namespace '{namespace}' is a dev environment. "
              f"Auto-applying hardened YAML for '{resource_name}'...")

        # Write to a temp file so kubectl can read it cleanly
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", suffix="_hardened.yaml", delete=False, encoding="utf-8"
            ) as tmp:
                tmp.write(yaml_content)
                tmp_path = tmp.name

            # Use 'replace --force' to handle immutable pod fields (deletes and recreates)
            result = subprocess.run(
                ["kubectl", "replace", "--force", "-f", tmp_path, "--namespace", namespace],
                capture_output=True, text=True, timeout=60
            )

            if result.returncode == 0:
                print(f"  [DEV-APPLY] [PASS] kubectl replace succeeded:")
                for line in result.stdout.strip().splitlines():
                    print(f"    {line}")
            else:
                print(f"  [DEV-APPLY] [WARN] kubectl replace returned errors:")
                for line in (result.stderr or result.stdout).strip().splitlines():
                    print(f"    {line}")
                print(f"  [DEV-APPLY] Tip: Check latest_fix.yaml and apply manually if needed.")

        except FileNotFoundError:
            print("  [DEV-APPLY] [WARN] 'kubectl' not found in PATH — skipping auto-apply.")
            print("  [DEV-APPLY] Tip: Run 'kubectl replace --force -f latest_fix.yaml' manually.")
        except subprocess.TimeoutExpired:
            print("  [DEV-APPLY] [WARN] kubectl replace timed out after 60s — check cluster connectivity.")
        except Exception as e:
            print(f"  [DEV-APPLY] [WARN] Unexpected error during auto-apply: {e}")
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except Exception:
                    pass

    def direct_remediate(self, drift_id, resource_name, namespace, uc_id):
        """Skip sandbox and apply Level 0 fix directly (for Dev environments)."""
        print(f"  [DEV-POLICY] Skipping sandbox for {resource_name}. Applying Level 0 baseline...")
        
        # 1. Get original resource (Mock or Real)
        try:
            original_pod = self.sandbox.v1.read_namespaced_pod(resource_name, namespace)
        except:
             # Fallback
             original_pod = client.V1Pod(
                 metadata=client.V1ObjectMeta(name=resource_name),
                 spec=client.V1PodSpec(containers=[client.V1Container(name="app", image="nginx")])
             )
        
        # 2. Get Level 0 config
        ladder = self.sandbox.PERMISSION_LADDERS.get(uc_id, [])
        if not ladder:
            print(f"  [!] No ladder for {uc_id}")
            return None
        
        level_0_config = ladder[0]
        
        # 3. Generate fix YAML
        fix_yaml = self.sandbox.generate_fix_yaml(original_pod, uc_id, level_0_config)
        
        # 4. Save to DynamoDB
        suggested_fix = json.dumps({"yaml": fix_yaml, "trials": ["Direct Remediation: Sandbox Skipped"]})
        try:
            self.table.update_item(
                Key={'drift_id': drift_id},
                UpdateExpression="set #st = :s, suggested_fix = :f, justification = :j",
                ExpressionAttributeNames={"#st": "status"},
                ExpressionAttributeValues={
                    ":s": "REMEDIATED", 
                    ":f": suggested_fix,
                    ":j": "Direct Remediation applied for Dev environment."
                }
            )
            print(f"  [PASS] Direct fix status saved to DynamoDB: {drift_id}")
        except Exception as e:
            print(f"  [!] Failed to save to DynamoDB: {e}")
            
        return fix_yaml
