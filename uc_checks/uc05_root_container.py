from kubernetes import client

def check(namespace):
    v1 = client.CoreV1Api()
    violations = []
    pods = v1.list_namespaced_pod(namespace)
    for pod in pods.items:
        for container in pod.spec.containers:
            sec = container.security_context
            # UC-05 drift should be reserved for the hard non-root control.
            # ROFS and capability-drop gaps are surfaced later as advisories.
            is_root_secure = False
            if sec and (sec.run_as_non_root is True or (sec.run_as_user is not None and sec.run_as_user > 0)):
                is_root_secure = True
            elif pod.spec.security_context:
                psc = pod.spec.security_context
                if psc.run_as_non_root is True or (psc.run_as_user is not None and psc.run_as_user > 0):
                    is_root_secure = True

            if not is_root_secure:
                violations.append(f"pod/{pod.metadata.name}")
                break
    return violations
