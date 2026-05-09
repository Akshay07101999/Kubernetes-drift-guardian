from kubernetes import client, config

def check(namespace):
    rbac = client.RbacAuthorizationV1Api()
    core = client.CoreV1Api()
    violations = []
    
    # 1. Identify Wildcard Roles and ClusterRoles
    bad_roles = [] # List of (Kind, Name)
    
    # Check Namespaced Roles
    roles = rbac.list_namespaced_role(namespace)
    for role in roles.items:
        if role.rules:
            for rule in role.rules:
                if '*' in (rule.api_groups or []) and '*' in (rule.resources or []) and '*' in (rule.verbs or []):
                    bad_roles.append(("Role", role.metadata.name))
                    break

    # Check ClusterRoles (only if checking prod to avoid duplicate events)
    if namespace == 'prod':
        cluster_roles = rbac.list_cluster_role()
        for crole in cluster_roles.items:
            if crole.metadata.name.startswith("system:") or crole.metadata.name in ["cluster-admin", "admin", "edit", "view"]:
                continue
            if crole.rules:
                for rule in crole.rules:
                    if '*' in (rule.api_groups or []) and '*' in (rule.resources or []) and '*' in (rule.verbs or []):
                        bad_roles.append(("ClusterRole", crole.metadata.name))
                        break

    if not bad_roles:
        return []

    # 2. Find ServiceAccounts bound to these bad roles in this namespace
    impacted_sas = {} # SA_Name -> List of Bad Roles
    
    # Check RoleBindings
    rbs = rbac.list_namespaced_role_binding(namespace)
    # Check ClusterRoleBindings
    crbs = rbac.list_cluster_role_binding()
    
    all_bindings = rbs.items + crbs.items
    
    for b in all_bindings:
        for r_kind, r_name in bad_roles:
            if b.role_ref.kind == r_kind and b.role_ref.name == r_name:
                for sub in b.subjects:
                    if sub.kind == "ServiceAccount" and (sub.namespace == namespace or not sub.namespace):
                        if sub.name not in impacted_sas:
                            impacted_sas[sub.name] = []
                        impacted_sas[sub.name].append(f"{r_kind}/{r_name}")

    # 3. Identify Pods in this namespace using those ServiceAccounts
    pods = core.list_namespaced_pod(namespace)
    for pod in pods.items:
        sa = pod.spec.service_account_name or "default"
        if sa in impacted_sas:
            for role_info in impacted_sas[sa]:
                violations.append(f"Pod/{pod.metadata.name} (via {role_info})")

    # 4. Fallback: If no pods are currently impacted but a wildcard Role exists, report the Role
    if not violations:
        for r_kind, r_name in bad_roles:
            violations.append(f"{r_kind}/{r_name} (Overly Permissive)")

    return list(set(violations)) # Remove duplicates
