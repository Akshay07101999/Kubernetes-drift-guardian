from kubernetes import client, config

def check(namespace):
    v1 = client.CoreV1Api()
    violations = []
    pods = v1.list_namespaced_pod(namespace)
    for pod in pods.items:
        # Check pod-level host namespace escapes
        if pod.spec.host_pid or pod.spec.host_network or pod.spec.host_ipc:
            violations.append(f"pod/{pod.metadata.name}")
            continue

        for container in pod.spec.containers:
            sec = container.security_context
            # Flag if privileged mode is on OR if privilege escalation is NOT explicitly disabled
            # (Kubernetes defaults it to True, so 'None' is a drift from our hardened baseline)
            is_privileged = sec and sec.privileged
            is_escalation_allowed = not sec or sec.allow_privilege_escalation is not False

            if is_privileged or is_escalation_allowed:
                violations.append(f"pod/{pod.metadata.name}")
                break



    return violations
