from kubernetes import client

def check(namespace):
    net = client.NetworkingV1Api()
    violations = []
    policies = net.list_namespaced_network_policy(namespace)
    if not policies.items:
        violations.append(f"Namespace/{namespace}")
    return violations
