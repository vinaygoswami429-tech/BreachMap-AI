from .models import ScanResult
from .rules import make_finding


def _values(value):
    """Normalize IAM Action/Resource values to a list of strings."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [item for item in value if isinstance(item, str)]
    return []


def _has_wildcard_permission(statement):
    """Detect broad IAM wildcard actions/resources, including service:* patterns."""
    if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
        return False
    actions = _values(statement.get("Action"))
    resources = _values(statement.get("Resource"))
    return any("*" in item or "?" in item for item in actions + resources)

def scan_aws(region=None, profile=None) -> ScanResult:
    """Read-only AWS scan. Uses caller's existing credentials; never mutates cloud resources."""
    try:
        import boto3
    except ImportError:
        return ScanResult([], 0, "AWS account", ["boto3 is not installed. Install requirements.txt."])
    try:
        session = boto3.Session(profile_name=profile or None, region_name=region or None)
        s3 = session.client("s3")
        ec2 = session.client("ec2")
        iam = session.client("iam")
        rds = session.client("rds")
        cloudtrail = session.client("cloudtrail")
        findings, resources, errors = [], 0, []

        try:
            for bucket in s3.list_buckets().get("Buckets", []):
                name = bucket["Name"]; resources += 1
                try:
                    acl = s3.get_bucket_acl(Bucket=name)
                    grants = acl.get("Grants", [])
                    public = any(
                        g.get("Grantee", {}).get("URI", "").endswith("/AllUsers") or
                        g.get("Grantee", {}).get("URI", "").endswith("/AuthenticatedUsers")
                        for g in grants
                    )
                    if public:
                        findings.append(make_finding("AWS-S3-001", "S3 bucket has public ACL grants", "CRITICAL",
                            f"s3://{name}", "AWS live scan", "Public group ACL grant found",
                            "Public ACL grants can expose objects.", "Remove public grants and enable S3 Block Public Access.", "Storage"))
                except Exception as e: errors.append(f"S3 ACL {name}: {e}")
                try:
                    pab = s3.get_public_access_block(Bucket=name).get("PublicAccessBlockConfiguration", {})
                    if not all(pab.get(k) is True for k in ("BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets")):
                        findings.append(make_finding("AWS-S3-002", "S3 public access block is incomplete", "HIGH",
                            f"s3://{name}", "AWS live scan", str(pab), "S3 public access protections are incomplete.",
                            "Enable all four public-access block controls.", "Storage"))
                except Exception as e:
                    # Missing configuration is a finding; access denied is reported as an error.
                    if "NoSuchPublicAccessBlockConfiguration" in str(e):
                        findings.append(make_finding("AWS-S3-002", "S3 public access block is not configured", "HIGH",
                            f"s3://{name}", "AWS live scan", str(e), "No bucket public-access block configuration was found.",
                            "Configure all four public-access block controls.", "Storage"))
                    else: errors.append(f"S3 public access block {name}: {e}")
        except Exception as e: errors.append(f"S3 listing: {e}")

        try:
            for group in ec2.describe_security_groups().get("SecurityGroups", []):
                resources += 1
                for perm in group.get("IpPermissions", []):
                    cidrs = [x.get("CidrIp") for x in perm.get("IpRanges", [])]
                    cidrs += [x.get("CidrIpv6") for x in perm.get("Ipv6Ranges", [])]
                    if "0.0.0.0/0" in cidrs or "::/0" in cidrs:
                        findings.append(make_finding("AWS-EC2-001", "Security group allows internet-wide ingress", "HIGH",
                            group.get("GroupId"), "AWS live scan", str(perm), "Ingress is open to the internet.",
                            "Limit ingress to known source ranges and required ports.", "Network"))
                        break
        except Exception as e: errors.append(f"EC2 security groups: {e}")

        try:
            for policy in iam.list_policies(Scope="Local").get("Policies", []):
                resources += 1
                arn = policy["Arn"]
                try:
                    version = iam.get_policy_version(PolicyArn=arn, VersionId=iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"])
                    doc = version["PolicyVersion"]["Document"]
                    statements = doc.get("Statement", [])
                    if isinstance(statements, dict): statements = [statements]
                    for st in statements:
                        if _has_wildcard_permission(st):
                            findings.append(make_finding("AWS-IAM-001", "IAM policy uses wildcard permissions", "HIGH",
                                policy["PolicyName"], "AWS live scan", str(st), "An Allow statement includes wildcard action or resource.",
                                "Replace wildcard grants with least-privilege actions and resource ARNs.", "Identity"))
                            break
                except Exception as e: errors.append(f"IAM policy {policy.get('PolicyName')}: {e}")
        except Exception as e: errors.append(f"IAM policies: {e}")

        try:
            for db in rds.describe_db_instances().get("DBInstances", []):
                resources += 1
                if db.get("PubliclyAccessible") or not db.get("StorageEncrypted"):
                    findings.append(make_finding("AWS-RDS-001", "RDS has unsafe exposure or encryption settings", "HIGH",
                        db.get("DBInstanceIdentifier"), "AWS live scan",
                        f"PubliclyAccessible={db.get('PubliclyAccessible')}; StorageEncrypted={db.get('StorageEncrypted')}",
                        "Database is publicly accessible or storage encryption is disabled.",
                        "Disable public accessibility and enable encryption where supported.", "Database"))
        except Exception as e: errors.append(f"RDS: {e}")

        try:
            trails = cloudtrail.describe_trails(includeShadowTrails=False).get("trailList", [])
            resources += len(trails)
            for trail in trails:
                try:
                    status = cloudtrail.get_trail_status(Name=trail["TrailARN"])
                    if not status.get("IsLogging"):
                        findings.append(make_finding("AWS-LOG-001", "CloudTrail logging is disabled", "HIGH",
                            trail.get("Name"), "AWS live scan", str(status), "Trail exists but is not logging.",
                            "Enable logging and validate multi-region coverage.", "Logging"))
                except Exception as e: errors.append(f"CloudTrail {trail.get('Name')}: {e}")
        except Exception as e: errors.append(f"CloudTrail: {e}")

        return ScanResult(findings, resources, "AWS live read-only scan", errors)
    except Exception as exc:
        return ScanResult([], 0, "AWS live scan", [f"AWS session could not be created: {exc}"])
