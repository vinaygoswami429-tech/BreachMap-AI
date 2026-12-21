from .rules import risk_score

_SEVERITY = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
_CATEGORY_WEIGHT = {"Identity": 1.25, "Network": 1.20, "Database": 1.15, "Storage": 1.10, "Logging": 0.90}


def prioritize(findings):
    """Sort findings by severity and security-domain impact."""
    return sorted(findings, key=lambda f: (_SEVERITY.get(f.severity, 0) * _CATEGORY_WEIGHT.get(f.category, 1), f.title), reverse=True)


def build_attack_paths(findings):
    """Build explainable attack-path hypotheses, not confirmed exploit chains."""
    nodes, edges, paths = [], [], []
    for i, f in enumerate(findings):
        nodes.append({"id": f"n{i}", "label": f.title, "resource": f.resource,
                      "severity": f.severity, "category": f.category,
                      "rule_id": f.rule_id, "evidence": f.evidence[:300]})

    network = [(i, f) for i, f in enumerate(findings) if f.category == "Network"]
    identity = [(i, f) for i, f in enumerate(findings) if f.category == "Identity"]
    data = [(i, f) for i, f in enumerate(findings) if f.category in ("Storage", "Database")]

    def add_path(indices, title, rationale):
        if len(indices) < 2:
            return
        ids = [f"n{i}" for i in indices]
        fs = [findings[i] for i in indices]
        score = min(100, sum(_SEVERITY.get(f.severity, 0) * 12 for f in fs))
        paths.append({"title": title, "nodes": ids, "resources": [f.resource for f in fs],
                      "severity": max(fs, key=lambda f: _SEVERITY.get(f.severity, 0)).severity,
                      "heuristic_score": score, "rationale": rationale, "validation_required": True})
        for a, b in zip(ids, ids[1:]):
            edges.append({"from": a, "to": b, "label": "potential relationship"})

    for ni, _ in network:
        for di, _ in data:
            add_path([ni, di], "Internet exposure → data resource",
                     "An internet-wide ingress rule and a storage/database risk coexist. Confirm the security group is attached to a reachable workload and that workload can access this data resource.")
    for ii, _ in identity:
        for di, _ in data:
            add_path([ii, di], "Excessive identity permissions → data resource",
                     "A wildcard IAM permission and a data-resource finding coexist. Confirm the policy is attached to an active principal and that its permissions reach this resource.")
    for i, f in enumerate(findings):
        if f.rule_id == "AWS-RDS-001" and "public" in (f.evidence + f.description).lower():
            paths.append({"title": "Potential direct database exposure", "nodes": [f"n{i}"],
                          "resources": [f.resource], "severity": f.severity,
                          "heuristic_score": min(100, _SEVERITY.get(f.severity, 0) * 20),
                          "rationale": "The finding indicates possible public accessibility. Verify subnet routing, security groups, authentication and actual reachability.",
                          "validation_required": True})

    return {"nodes": nodes, "edges": edges, "paths": paths,
            "note": "Attack paths are heuristic hypotheses, not proof of exploitability. Validate resource relationships, routing, security groups, IAM attachments, trust policies and runtime reachability."}


def attack_path_mermaid(graph):
    lines = ["flowchart LR"]
    for n in graph["nodes"]:
        label = (n["label"] + " — " + n["severity"]).replace('"', "'").replace("\n", " ")
        lines.append(f'  {n["id"]}["{label}"]')
    for e in graph["edges"]:
        label = e["label"].replace('"', "'")
        lines.append(f'  {e["from"]} -->|"{label}"| {e["to"]}')
    return "\n".join(lines)


def compare_findings(before, after):
    old = {f.fingerprint for f in before}
    new = {f.fingerprint for f in after}
    resolved, remaining, added = sorted(old - new), sorted(old & new), sorted(new - old)
    return {"resolved": resolved, "remaining": remaining, "new": added,
            "verified": bool(resolved) and not remaining and not added}
