# drift_kb.py

IMAGE_KNOWLEDGE_BASE = {
    # ── WEB SERVERS & PROXIES ───────────────────────────────────────────────
    "nginx": {"writable_paths": ["/var/cache/nginx", "/var/run/nginx", "/run", "/var/log/nginx", "/tmp"], "min_level": 4, "min_level_reason": "Nginx binds port 80", "rofs_hardened": True, "semantic_probe": {"tcpSocket": {"port": 80}}},
    "apache": {"writable_paths": ["/var/run/apache2", "/var/log/apache2", "/tmp"], "min_level": 4, "min_level_reason": "Apache binds port 80/443", "rofs_hardened": True},
    "httpd": {"writable_paths": ["/usr/local/apache2/logs", "/tmp"], "min_level": 4, "min_level_reason": "httpd binds port 80", "rofs_hardened": True},
    "traefik": {"writable_paths": ["/tmp"], "min_level": 4, "min_level_reason": "Traefik binds port 80/443", "rofs_hardened": True},
    "caddy": {"writable_paths": ["/data", "/config", "/tmp"], "min_level": 4, "min_level_reason": "Caddy binds port 80/443", "rofs_hardened": True},
    "haproxy": {"writable_paths": ["/var/run", "/tmp"], "min_level": 4, "min_level_reason": "HAProxy binds port 80/443", "rofs_hardened": True},
    "kong": {"writable_paths": ["/usr/local/kong", "/tmp"], "min_level": 4, "min_level_reason": "Kong binds port 80/443"},
    "envoy": {"writable_paths": ["/tmp", "/var/log/envoy"], "min_level": 0, "min_level_reason": "Envoy writes admin socket and access logs"},

    # ── RELATIONAL DATABASES ────────────────────────────────────────────────
    "postgres": {"writable_paths": ["/var/run/postgresql", "/tmp", "/var/log/postgresql", "/var/cache/postgresql"], "persistence_paths": ["/var/lib/postgresql/data"], "min_level": 1, "min_level_reason": "Postgres needs UID 999", "rofs_hardened": False, "semantic_probe": {"exec": {"command": ["pg_isready", "-U", "postgres"]}}},
    "mysql": {"writable_paths": ["/var/run/mysqld", "/tmp", "/var/lib/mysql"], "persistence_paths": ["/var/lib/mysql"], "min_level": 10, "min_level_reason": "MySQL needs default UID", "rofs_hardened": False, "semantic_probe": {"exec": {"command": ["mysqladmin", "ping"]}}},
    "mariadb": {"writable_paths": ["/var/run/mysqld", "/tmp", "/var/lib/mysql"], "persistence_paths": ["/var/lib/mysql"], "min_level": 10, "min_level_reason": "MariaDB needs default UID", "rofs_hardened": False},
    "cockroach": {"writable_paths": ["/cockroach/cockroach-data", "/tmp"], "persistence_paths": ["/cockroach/cockroach-data"], "min_level": 10, "min_level_reason": "Cockroach needs default UID", "rofs_hardened": False},

    # ── NOSQL & DOCUMENT STORES ─────────────────────────────────────────────
    "mongodb": {"writable_paths": ["/data/db", "/data/configdb", "/var/run/mongodb", "/tmp"], "persistence_paths": ["/data/db"], "min_level": 11, "min_level_reason": "MongoDB runs as root to chown /data/db", "rofs_hardened": False},
    "mongo": {"writable_paths": ["/var/run/mongodb", "/tmp"], "min_level": 11, "min_level_reason": "MongoDB runs as root to chown /data/db"},
    "cassandra": {"writable_paths": ["/var/lib/cassandra", "/tmp", "/var/log/cassandra"], "persistence_paths": ["/var/lib/cassandra"], "min_level": 10, "min_level_reason": "Cassandra needs default UID"},
    "couchdb": {"writable_paths": ["/opt/couchdb/data", "/tmp"], "persistence_paths": ["/opt/couchdb/data"], "min_level": 10, "min_level_reason": "CouchDB needs default UID"},
    "neo4j": {"writable_paths": ["/data", "/logs", "/var/lib/neo4j", "/tmp"], "persistence_paths": ["/data"], "min_level": 10, "min_level_reason": "Neo4j needs default UID"},

    # ── IN-MEMORY CACHES ────────────────────────────────────────────────────
    "redis": {"writable_paths": ["/data", "/var/run/redis", "/tmp"], "persistence_paths": ["/data"], "min_level": 2, "min_level_reason": "Redis chowns /data", "rofs_hardened": True, "semantic_probe": {"exec": {"command": ["redis-cli", "ping"]}}},
    "memcached": {"writable_paths": ["/tmp"], "min_level": 0, "min_level_reason": "Memcached is purely in-memory"},

    # ── MESSAGE QUEUES & STREAMING ──────────────────────────────────────────
    "kafka": {"writable_paths": ["/var/lib/kafka", "/tmp"], "min_level": 10, "min_level_reason": "Kafka needs default UID"},
    "zookeeper": {"writable_paths": ["/var/lib/zookeeper", "/tmp"], "min_level": 10, "min_level_reason": "ZooKeeper needs default UID"},
    "rabbitmq": {"writable_paths": ["/var/lib/rabbitmq", "/var/log/rabbitmq", "/tmp"], "min_level": 10, "min_level_reason": "RabbitMQ needs default UID"},
    "nats": {"writable_paths": ["/tmp"], "min_level": 0, "min_level_reason": "NATS uses /tmp"},
    "activemq": {"writable_paths": ["/opt/activemq/data", "/tmp"], "min_level": 10, "min_level_reason": "ActiveMQ needs default UID"},

    # ── SEARCH ENGINES ──────────────────────────────────────────────────────
    "elasticsearch": {"writable_paths": ["/usr/share/elasticsearch/data", "/usr/share/elasticsearch/logs", "/tmp"], "persistence_paths": ["/usr/share/elasticsearch/data"], "min_level": 10, "min_level_reason": "Elasticsearch needs default UID"},
    "solr": {"writable_paths": ["/var/solr", "/tmp"], "min_level": 10, "min_level_reason": "Solr needs default UID"},

    # ── OBSERVABILITY & MONITORING ──────────────────────────────────────────
    "prometheus": {"writable_paths": ["/prometheus", "/tmp"], "min_level": 0, "min_level_reason": "Prometheus runs as nobody"},
    "grafana": {"writable_paths": ["/var/lib/grafana", "/etc/grafana", "/tmp", "/var/log/grafana"], "min_level": 0, "min_level_reason": "Grafana runs as grafana user"},
    "loki": {"writable_paths": ["/loki", "/tmp"], "min_level": 0, "min_level_reason": "Loki runs as loki user"},
    "alertmanager": {"writable_paths": ["/alertmanager", "/tmp"], "min_level": 0, "min_level_reason": "Alertmanager runs as nobody"},
    "jaeger": {"writable_paths": ["/tmp"], "min_level": 0, "min_level_reason": "Jaeger runs as non-root"},
    "telegraf": {"writable_paths": ["/tmp"], "min_level": 0, "min_level_reason": "Telegraf needs /tmp"},
    "node-exporter": {"writable_paths": [], "min_level": 0, "min_level_reason": "Node exporter is stateless"},
    "kibana": {"writable_paths": ["/usr/share/kibana/data", "/tmp"], "min_level": 10, "min_level_reason": "Kibana needs default UID"},
    "datadog": {"writable_paths": ["/var/run/datadog", "/tmp"], "min_level": 0, "min_level_reason": "Datadog agent needs /tmp"},

    # ── LOG SHIPPERS ────────────────────────────────────────────────────────
    "fluentd": {"writable_paths": ["/var/log/fluent", "/tmp"], "min_level": 2, "min_level_reason": "Fluentd reads host logs"},
    "fluentbit": {"writable_paths": ["/tmp"], "min_level": 2, "min_level_reason": "Fluent Bit reads host logs"},
    "logstash": {"writable_paths": ["/usr/share/logstash/data", "/tmp"], "min_level": 10, "min_level_reason": "Logstash needs default UID"},

    # ── SERVICE MESH SIDECARS ───────────────────────────────────────────────
    "proxyv2": {"writable_paths": ["/etc/istio/proxy", "/var/lib/istio", "/var/log/istio", "/tmp"], "min_level": 0, "min_level_reason": "Istio proxy writes certs and logs"},
    "linkerd-proxy": {"writable_paths": ["/tmp"], "min_level": 0, "min_level_reason": "Linkerd proxy needs /tmp"},
    
    # ── GITOPS & SECRET MANAGEMENT ──────────────────────────────────────────
    "argocd": {"writable_paths": ["/home/argocd", "/tmp"], "min_level": 0, "min_level_reason": "ArgoCD runs as argocd"},
    "vault": {"writable_paths": ["/vault/data", "/vault/logs", "/tmp"], "min_level": 0, "min_level_reason": "Vault runs as vault"},
    "consul": {"writable_paths": ["/consul/data", "/tmp"], "min_level": 0, "min_level_reason": "Consul runs as consul"},
    "flux": {"writable_paths": ["/tmp"], "min_level": 0, "min_level_reason": "Flux runs as non-root"},

    # ── CI/CD ENGINES ───────────────────────────────────────────────────────
    "jenkins": {"writable_paths": ["/var/jenkins_home", "/tmp"], "min_level": 10, "min_level_reason": "Jenkins needs default UID"},
    "sonarqube": {"writable_paths": ["/opt/sonarqube/data", "/opt/sonarqube/logs", "/opt/sonarqube/temp", "/tmp"], "min_level": 10, "min_level_reason": "SonarQube needs default UID"},
    "gitlab": {"writable_paths": ["/var/opt/gitlab", "/var/log/gitlab", "/tmp"], "min_level": 10, "min_level_reason": "GitLab needs default UID"},

    # ── RUNTIMES & LANGUAGES ────────────────────────────────────────────────
    "python": {"writable_paths": ["/tmp"], "min_level": 0, "min_level_reason": "Python uses /tmp for scratch"},
    "golang": {"writable_paths": ["/tmp"], "min_level": 0, "min_level_reason": "Go uses /tmp"},
    "ruby": {"writable_paths": ["/tmp", "/app/tmp", "/app/log"], "min_level": 0, "min_level_reason": "Ruby uses /tmp"},
    "java": {"writable_paths": ["/tmp"], "min_level": 0, "min_level_reason": "JVM uses /tmp"},
    "eclipse-temurin": {"writable_paths": ["/tmp"], "min_level": 0, "min_level_reason": "JVM uses /tmp"},
    "openjdk": {"writable_paths": ["/tmp"], "min_level": 0, "min_level_reason": "JVM uses /tmp"},
    "dotnet": {"writable_paths": ["/tmp"], "min_level": 0, "min_level_reason": ".NET uses /tmp"},
    "node": {"writable_paths": ["/tmp"], "min_level": 2, "min_level_reason": "Node.js apps write to /tmp"},
    "php": {"writable_paths": ["/tmp"], "min_level": 0, "min_level_reason": "PHP uses /tmp"},

    # ── BASE OS & UTILS ─────────────────────────────────────────────────────
    "alpine": {"writable_paths": ["/tmp"], "min_level": 0, "min_level_reason": "Alpine uses /tmp"},
    "busybox": {"writable_paths": ["/tmp"], "min_level": 0, "min_level_reason": "Busybox uses /tmp"},
    "ubuntu": {"writable_paths": ["/var/cache/apt", "/var/lib/apt", "/var/log/apt", "/tmp", "/run"], "min_level": 2, "min_level_reason": "Ubuntu apt writes to /var/cache/apt"},
    "debian": {"writable_paths": ["/var/cache/apt", "/var/lib/apt", "/var/log/apt", "/tmp", "/run"], "min_level": 2, "min_level_reason": "Debian apt writes to /var/cache/apt"},
    "centos": {"writable_paths": ["/var/cache/yum", "/tmp"], "min_level": 2, "min_level_reason": "Centos yum writes to /var/cache/yum"},
}

PROBE_PROFILES = {
    "postgres":       (5,  5,  24),
    "mysql":          (5,  5,  24),
    "mariadb":        (5,  5,  24),
    "mongo":          (5,  5,  24),
    "elasticsearch":  (10, 10, 18),
    "kafka":          (10, 10, 18),
    "cassandra":      (10, 10, 18),
    "jenkins":        (10, 10, 18),
    "sonarqube":      (10, 10, 18),
    "grafana":        (5,  5,  18),
    "java":           (5,  10, 12),
    "spring":         (5,  10, 12),
    "tomcat":         (5,  10, 12),
    "prometheus":     (10, 10, 18),
    "redis":          (2,  3,  20),
    "rabbitmq":       (5,  5,  18),
    "zookeeper":      (5,  5,  18),
    "jupyter":        (10, 5,  12),
    "kong":           (5,  5,  12),
    "neo4j":          (10, 10, 18),
    "couchdb":        (5,  5,  18),
    "gitlab":         (30, 10, 30),
}

ROLE_CAP_CEILING = {
    "main_app":           {"caps": None,  "max_uid": None,  "rofs": None},
    "log_shipper":        {"caps": ["DAC_READ_SEARCH"],                    "max_uid": 1000, "rofs": True},
    "metrics_collector":  {"caps": ["DAC_READ_SEARCH"],                    "max_uid": 1000, "rofs": False},
    "metrics_exporter":   {"caps": [],                                     "max_uid": 1000, "rofs": True},
    "backup_agent":       {"caps": ["DAC_READ_SEARCH", "FOWNER"],          "max_uid": 1000, "rofs": False},
    "sidecar":            {"caps": [],                                     "max_uid": 1000, "rofs": True},
    "init_helper":        {"caps": ["CHOWN", "FOWNER", "DAC_OVERRIDE"],    "max_uid": 0,    "rofs": False},
    "service_mesh":       {"caps": ["NET_ADMIN", "NET_RAW"],               "max_uid": 1337, "rofs": True},
    "debugger":           {"caps": ["SYS_PTRACE", "DAC_READ_SEARCH"],      "max_uid": 0,    "rofs": False},
}

def get_image_kb(image: str) -> dict:
    """Resolve IMAGE_KNOWLEDGE_BASE entry from a full image reference.
    Handles registry prefixes, tags, and SHA digests.
    """
    if not image:
        return {}
    img_lower = image.lower()
    base_name = img_lower.split("/")[-1].split(":")[0].split("@")[0]
    return IMAGE_KNOWLEDGE_BASE.get(base_name, {})
