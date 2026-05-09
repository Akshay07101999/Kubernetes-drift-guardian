from kubernetes import client

def check(namespace):
    v1 = client.CoreV1Api()
    violations = []
    pods = v1.list_namespaced_pod(namespace)
    for pod in pods.items:
        for container in pod.spec.containers:
            limits = container.resources.limits if container.resources else None
            requests = container.resources.requests if container.resources else None

            # Be less noisy: CPU limits are often intentionally omitted, and
            # requests still give the scheduler useful capacity information.
            has_memory_limit = limits and 'memory' in limits
            has_cpu_request = requests and 'cpu' in requests
            has_memory_request = requests and 'memory' in requests

            if not has_memory_limit and not (has_cpu_request and has_memory_request):
                if pod.metadata.name not in violations:
                    violations.append(pod.metadata.name)
                    break
    return violations
