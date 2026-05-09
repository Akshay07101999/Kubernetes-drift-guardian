from kubernetes import client

def check(namespace):
    v1 = client.CoreV1Api()
    violations = []
    pods = v1.list_namespaced_pod(namespace)
    for pod in pods.items:
        for container in pod.spec.containers:
            if container.env:
                for env in container.env:
                    if env.value:
                        if "PASSWORD" in env.name.upper() or "SECRET" in env.name.upper():
                            violations.append(pod.metadata.name)
                            break
    return violations
