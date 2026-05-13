import sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

with open('sandbox_manager.py', encoding='utf-8') as f:
    content = f.read()

old = '                _policy_signals = [\n                    "admission webhook",   # OPA / Kyverno webhook denied it\n                    "denied",              # explicit deny\n                    "violat",              # "violates policy"\n                    "forbid",              # "forbidden"\n                    "restricted",          # PSA restricted profile\n                    "baseline",            # PSA baseline profile\n                    "privileged",          # PSA privileged block\n                    "policy",              # generic policy message\n                    "security",            # generic security message\n                ]'

new = '                _policy_signals = [\n                    # Standard Kubernetes / PSA signals\n                    "admission webhook",   # OPA / Kyverno webhook denied it\n                    "denied",              # explicit deny\n                    "violat",              # "violates policy"\n                    "forbid",              # "forbidden"\n                    "restricted",          # PSA restricted profile\n                    "baseline",            # PSA baseline profile\n                    "privileged",          # PSA privileged block\n                    "policy",              # generic policy message\n                    "security",            # generic security message\n                    # Gatekeeper / OPA Constraint Framework\n                    "constraint",          # ConstraintTemplate violation\n                    "rego",                # OPA Rego evaluation error\n                    "not allowed",         # Gatekeeper deny message\n                    # Kyverno\n                    "validation failed",   # Kyverno validation rule\n                    "must not",            # Kyverno message pattern\n                    "cannot",              # Kyverno deny pattern\n                    # Generic custom webhooks\n                    "rejected by",         # Custom webhook rejection prefix\n                    "blocked",             # Custom webhook block message\n                ]'

if old in content:
    content = content.replace(old, new, 1)
    with open('sandbox_manager.py', 'w', encoding='utf-8') as f:
        f.write(content)
    print("SUCCESS: webhook signals expanded")
else:
    print("NOT FOUND — printing surrounding context:")
    idx = content.find('_policy_signals')
    print(repr(content[idx:idx+600]))
