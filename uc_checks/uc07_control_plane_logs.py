from kubernetes import client

def check(namespace):
    v1 = client.CoreV1Api()
    violations = []
    
    if namespace != 'prod':
        return []
        
    cm = None
    try:
        cm = v1.read_namespaced_config_map("cluster-logging-config", "kube-system")
    except client.exceptions.ApiException as e:
        if e.status == 404:
            pass
            
    if not cm:
        # Returning a mock violation for demonstration if needed, or keeping it clean
        pass

    return violations
