from dataclasses import dataclass, asdict
from typing import Any

@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    resource: str
    source: str
    evidence: str
    description: str
    remediation: str
    category: str = "Configuration"
    confidence: str = "High"

    @property
    def fingerprint(self) -> str:
        return f"{self.rule_id}|{self.resource}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

@dataclass
class ScanResult:
    findings: list[Finding]
    scanned_resources: int
    source_name: str
    errors: list[str]

    def summary(self) -> dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts
