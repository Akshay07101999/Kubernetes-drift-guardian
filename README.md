# Drift Guardian: Autonomous Kubernetes Remediation Engine

Drift Guardian is a production-grade security engine designed to detect, analyze, and autonomously remediate configuration drift in Kubernetes clusters. Unlike static policy enforcers, Drift Guardian uses an **Iterative Sandbox Loop** and **Surgical AI Analysis** to find the minimum possible privileges required for a pod to function.

## 🚀 Key Features

*   **Autonomous Remediation**: Automatically detects drifts (Privileged mode, HostPath mounts, Root execution) and generates hardened YAML fixes.
*   **Surgical Sandbox Loop**: Tests fixes in an isolated namespace before applying them to production, ensuring zero application downtime.
*   **Intelligent "Smart Start"**: Combines a local Knowledge Base, LLM insights, and historical memory to skip "dumb" remediation levels.
*   **Role-Based Ceilings**: Enforces per-container permission caps (e.g., sidecars can't have `NET_ADMIN`).
*   **Security Scrubbing**: Aggressively strips dangerous host access ( `/etc`, `/proc`, `/var/run/docker.sock`) even if the original manifest requested them.

## 🛠 Architecture

1.  **Scanner (`drift_scanner.py`)**: Audits the cluster and identifies non-compliant workloads.
2.  **Sandbox Manager (`sandbox_manager.py`)**: Orchestrates the iterative testing environment.
3.  **Remediation Analyzer (`remediation_analyzer.py`)**: The "brain" that merges AI patches with security best practices.
4.  **Memory Store (`remediation_memory.py`)**: Persists successful fixes to speed up future remediations.

## 🚦 Getting Started

### Prerequisites
*   Kubernetes Cluster (Minikube/EKS/GKE)
*   Python 3.9+
*   `NVIDIA_API_KEY` (for AI-assisted log analysis)

### Installation
```bash
git clone https://github.com/Akshay07101999/Kubernetes-drift-guardian.git
cd drift-guardian/detection
pip install -r requirements.txt
```

### Running the Scanner
```bash
python drift_scanner.py
```

## 🔒 Security Philosophy
Drift Guardian operates on the principle of **Minimum Functional Privilege**. It will always prefer a failing pod over an insecure one, then iteratively work to make the pod functional through the most restrictive means possible (e.g., using `emptyDir` instead of a writable root).

---
*Created by the Drift Guardian Team.*
