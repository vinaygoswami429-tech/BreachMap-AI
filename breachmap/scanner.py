import json
from pathlib import Path
from typing import Any

from .models import ScanResult
from .rules import make_finding


def _walk(obj: Any, path="$"):
    if isinstance(obj, dict):
        yield path, obj
        for key, value in obj.items():
            yield from _walk(value, f"{path}.{key}")
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            yield from _walk(value, f"{path}[{index}]")


def _clean_hcl_string(value: str) -> str:
    """Remove surrounding quotes returned by python-hcl2."""
    value = value.strip()

    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        try:
            decoded = json.loads(value)
            if isinstance(decoded, str):
                return decoded
        except (json.JSONDecodeError, TypeError):
            return value[1:-1]

    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        return value[1:-1]

    return value


def _normalize_hcl(value: Any) -> Any:
    """Normalize HCL dictionaries, keys and string values recursively."""
    if isinstance(value, dict):
        return {
            _clean_hcl_string(str(key)): _normalize_hcl(item)
            for key, item in value.items()
        }

    if isinstance(value, list):
        return [_normalize_hcl(item) for item in value]

    if isinstance(value, tuple):
        return [_normalize_hcl(item) for item in value]

    if isinstance(value, str):
        return _clean_hcl_string(value)

    return value


def _contains_public_cidr(value: Any) -> bool:
    if isinstance(value, str):
        value = _clean_hcl_string(value)
        return value in ("0.0.0.0/0", "::/0")

    if isinstance(value, dict):
        return any(_contains_public_cidr(v) for v in value.values())

    if isinstance(value, (list, tuple)):
        return any(_contains_public_cidr(v) for v in value)

    return False


def _has_open_json_ingress(obj: dict) -> bool:
    if "ingress" in obj:
        return _contains_public_cidr(obj.get("ingress"))

    if "egress" in obj:
        return False

    return _contains_public_cidr({
        key: obj[key]
        for key in ("cidr", "cidr_blocks", "ipv6_cidr_blocks")
        if key in obj
    })


def scan_json_data(data: Any, source_name="JSON input") -> ScanResult:
    findings = []
    resources = 0

    for path, obj in _walk(data):
        if not isinstance(obj, dict):
            continue

        typ = str(obj.get("type", obj.get("resource_type", ""))).lower()
        values = json.dumps(obj, sort_keys=True).lower()

        resources += 1 if typ or "resource" in obj else 0

        if ("aws_s3_bucket_acl" in typ or "s3" in typ) and (
            "public-read" in values or "public-read-write" in values
        ):
            findings.append(make_finding(
                "AWS-S3-001",
                "S3 bucket allows public ACL access",
                "CRITICAL",
                path,
                source_name,
                values[:500],
                "Public ACL settings can expose bucket objects.",
                "Remove public ACL grants and enable S3 Block Public Access at account and bucket level.",
                "Storage"
            ))

        if ("aws_s3_bucket_public_access_block" in typ or "s3" in typ) and any(
            obj.get(key) is False for key in (
                "block_public_acls",
                "block_public_policy",
                "ignore_public_acls",
                "restrict_public_buckets"
            )
        ):
            findings.append(make_finding(
                "AWS-S3-002",
                "S3 public access block is incomplete",
                "HIGH",
                path,
                source_name,
                values[:500],
                "One or more S3 public-access protections are disabled.",
                "Set all four S3 public-access block controls to true.",
                "Storage"
            ))

        is_security_group = typ in ("aws_security_group", "security_group")

        is_ingress_rule = (
            typ == "aws_security_group_rule"
            and str(obj.get("rule_type", obj.get("direction", ""))).lower() == "ingress"
        )

        if (
            is_security_group and _has_open_json_ingress(obj)
        ) or (
            is_ingress_rule and _contains_public_cidr({
                key: obj[key]
                for key in ("cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv6")
                if key in obj
            })
        ):
            findings.append(make_finding(
                "AWS-EC2-001",
                "Security group allows internet-wide ingress",
                "HIGH",
                path,
                source_name,
                values[:500],
                "An ingress rule appears to accept traffic from any IPv4/IPv6 address.",
                "Restrict ingress CIDRs to trusted networks and only required ports.",
                "Network"
            ))

        if ("aws_iam_policy" in typ or "iam" in typ) and (
            '"action": "*"' in values
            or '"resource": "*"' in values
            or '"action": ["*"]' in values
            or '"resource": ["*"]' in values
        ):
            findings.append(make_finding(
                "AWS-IAM-001",
                "IAM policy uses wildcard permissions",
                "HIGH",
                path,
                source_name,
                values[:500],
                "Wildcard actions or resources may grant excessive privileges.",
                "Apply least privilege: enumerate required actions and resource ARNs.",
                "Identity"
            ))

        if ("aws_db_instance" in typ or "rds" in typ) and (
            '"storage_encrypted": false' in values
            or '"publicly_accessible": true' in values
        ):
            findings.append(make_finding(
                "AWS-RDS-001",
                "RDS instance has an unsafe exposure or encryption setting",
                "HIGH",
                path,
                source_name,
                values[:500],
                "Database configuration indicates public exposure or disabled storage encryption.",
                "Disable public accessibility, enable storage encryption, and restrict network access.",
                "Database"
            ))

        if ("aws_ebs_volume" in typ or "ebs" in typ) and '"encrypted": false' in values:
            findings.append(make_finding(
                "AWS-EBS-001",
                "EBS volume encryption is disabled",
                "MEDIUM",
                path,
                source_name,
                values[:500],
                "The volume is configured without encryption.",
                "Enable EBS encryption using an approved KMS key.",
                "Storage"
            ))

        if ("aws_cloudtrail" in typ or "cloudtrail" in typ) and '"enable_logging": false' in values:
            findings.append(make_finding(
                "AWS-LOG-001",
                "CloudTrail logging is disabled",
                "HIGH",
                path,
                source_name,
                values[:500],
                "Audit logging appears to be disabled.",
                "Enable multi-region CloudTrail logging and protect log integrity.",
                "Logging"
            ))

    unique = {finding.fingerprint: finding for finding in findings}
    return ScanResult(list(unique.values()), resources, source_name, [])


def scan_content(content: str, filename: str) -> ScanResult:
    suffix = Path(filename).suffix.lower()

    if suffix == ".json":
        try:
            data = json.loads(content)
        except (json.JSONDecodeError, UnicodeError) as exc:
            return ScanResult([], 0, Path(filename).name, [f"Could not parse JSON: {exc}"])

        return scan_json_data(data, Path(filename).name)

    if suffix in (".tf", ".hcl"):
        return scan_terraform_text(content, Path(filename).name)

    return ScanResult([], 0, Path(filename).name, [f"Unsupported file type: {suffix}"])


def scan_json_file(path: str) -> ScanResult:
    file_path = Path(path)

    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return ScanResult([], 0, file_path.name, [f"Could not parse JSON: {exc}"])

    return scan_json_data(data, file_path.name)


def scan_terraform_text(text: str, source_name="Terraform input") -> ScanResult:
    findings = []
    errors = []
    resources = 0

    try:
        import hcl2

        parsed = _normalize_hcl(hcl2.loads(text))
        resource_blocks = parsed.get("resource", [])

        for block in resource_blocks:
            if not isinstance(block, dict):
                continue

            for resource_type, instances in block.items():
                if not isinstance(instances, dict):
                    continue

                for name, config in instances.items():
                    resources += 1

                    if isinstance(config, dict):
                        _scan_tf_resource(
                            resource_type,
                            name,
                            config,
                            source_name,
                            findings
                        )

    except ImportError:
        errors.append(
            "python-hcl2 is not installed; Terraform scan unavailable. Install requirements.txt."
        )
    except Exception as exc:
        errors.append(f"Terraform parse error: {exc}")

    return ScanResult(_dedupe(findings), resources, source_name, errors)


def _scan_tf_resource(resource_type, name, config, source, findings):
    resource_type = _clean_hcl_string(str(resource_type))
    name = _clean_hcl_string(str(name))

    blob = json.dumps(config, sort_keys=True).lower()
    resource = f"{resource_type}.{name}"

    if resource_type == "aws_s3_bucket_acl" and (
        config.get("acl") in ("public-read", "public-read-write")
    ):
        findings.append(make_finding(
            "AWS-S3-001",
            "S3 bucket allows public ACL access",
            "CRITICAL",
            resource,
            source,
            blob[:500],
            "Public ACL settings can expose bucket objects.",
            "Remove public ACL grants and enable S3 Block Public Access.",
            "Storage"
        ))

    if resource_type == "aws_s3_bucket_public_access_block":
        keys = (
            "block_public_acls",
            "block_public_policy",
            "ignore_public_acls",
            "restrict_public_buckets"
        )

        if any(config.get(key) is False for key in keys):
            findings.append(make_finding(
                "AWS-S3-002",
                "S3 public access block is incomplete",
                "HIGH",
                resource,
                source,
                blob[:500],
                "One or more public-access protections are disabled.",
                "Set all four S3 public-access block controls to true.",
                "Storage"
            ))

    if resource_type == "aws_security_group":
        ingress = config.get("ingress", [])

        if not ingress and not config.get("egress"):
            ingress = {
                key: config[key]
                for key in ("cidr_blocks", "ipv6_cidr_blocks")
                if key in config
            }

        if _contains_public_cidr(ingress):
            findings.append(make_finding(
                "AWS-EC2-001",
                "Security group allows internet-wide ingress",
                "HIGH",
                resource,
                source,
                json.dumps(ingress, sort_keys=True)[:500],
                "An ingress rule appears to accept traffic from any address.",
                "Restrict ingress CIDRs to trusted networks and required ports.",
                "Network"
            ))

    if resource_type == "aws_security_group_rule":
        if str(config.get("type", "")).lower() == "ingress":
            cidrs = {
                key: config[key]
                for key in ("cidr_blocks", "ipv6_cidr_blocks")
                if key in config
            }

            if _contains_public_cidr(cidrs):
                findings.append(make_finding(
                    "AWS-EC2-001",
                    "Security group rule allows internet-wide ingress",
                    "HIGH",
                    resource,
                    source,
                    blob[:500],
                    "An ingress rule accepts traffic from any address.",
                    "Restrict ingress CIDRs to trusted networks and required ports.",
                    "Network"
                ))

    if resource_type in ("aws_iam_policy", "aws_iam_role_policy") and (
        '"action": "*"' in blob
        or '"resource": "*"' in blob
        or '"action": ["*"]' in blob
    ):
        findings.append(make_finding(
            "AWS-IAM-001",
            "IAM policy uses wildcard permissions",
            "HIGH",
            resource,
            source,
            blob[:500],
            "Wildcard actions/resources may grant excessive privileges.",
            "Replace wildcard permissions with least-privilege actions and ARNs.",
            "Identity"
        ))

    if resource_type == "aws_db_instance":
        if (
            config.get("storage_encrypted") is False
            or config.get("publicly_accessible") is True
        ):
            findings.append(make_finding(
                "AWS-RDS-001",
                "RDS has unsafe exposure or encryption settings",
                "HIGH",
                resource,
                source,
                blob[:500],
                "RDS is publicly accessible or storage encryption is disabled.",
                "Disable public accessibility and enable storage encryption.",
                "Database"
            ))

    if resource_type == "aws_ebs_volume":
        if config.get("encrypted") is False:
            findings.append(make_finding(
                "AWS-EBS-001",
                "EBS volume encryption is disabled",
                "MEDIUM",
                resource,
                source,
                blob[:500],
                "The EBS volume is configured without encryption.",
                "Enable EBS encryption using an approved KMS key.",
                "Storage"
            ))

    if resource_type == "aws_cloudtrail":
        if config.get("enable_logging") is False:
            findings.append(make_finding(
                "AWS-LOG-001",
                "CloudTrail logging is disabled",
                "HIGH",
                resource,
                source,
                blob[:500],
                "Audit logging is disabled.",
                "Enable multi-region CloudTrail logging and log-file validation.",
                "Logging"
            ))


def _dedupe(findings):
    return list({
        finding.fingerprint: finding
        for finding in findings
    }.values())


def scan_terraform_file(path: str) -> ScanResult:
    file_path = Path(path)

    try:
        content = file_path.read_text(encoding="utf-8")
        return scan_terraform_text(content, file_path.name)
    except Exception as exc:
        return ScanResult([], 0, file_path.name, [f"Could not read file: {exc}"])


def scan_path(path: str) -> ScanResult:
    file_path = Path(path)
    suffix = file_path.suffix.lower()

    if suffix == ".json":
        return scan_json_file(str(file_path))

    if suffix in (".tf", ".hcl"):
        return scan_terraform_file(str(file_path))

    return ScanResult(
        [],
        0,
        file_path.name,
        [f"Unsupported file type: {suffix}"]
    )