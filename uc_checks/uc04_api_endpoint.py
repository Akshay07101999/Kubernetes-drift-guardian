from kubernetes import client

def check(namespace):
    v1 = client.CoreV1Api()
    violations = []
    services = v1.list_namespaced_service(namespace)
    for svc in services.items:
        if svc.spec.type in ["NodePort", "LoadBalancer"]:
            violations.append(svc.metadata.name)
    return violations
