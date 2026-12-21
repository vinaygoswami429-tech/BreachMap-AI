from .models import Finding

SEVERITY_WEIGHT = {"CRITICAL": 10, "HIGH": 7, "MEDIUM": 4, "LOW": 1, "INFO": 0}

def make_finding(rule_id, title, severity, resource, source, evidence,
                 description, remediation, category="Configuration", confidence="High"):
    return Finding(rule_id, title, severity, str(resource), str(source), str(evidence),
                   description, remediation, category, confidence)

def risk_score(findings):
    # Transparent heuristic score, not a probability of breach.
    raw = sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in findings)
    return min(100, raw * 3)
