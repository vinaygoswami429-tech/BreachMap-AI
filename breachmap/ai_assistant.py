import os


def explain_findings(findings):
    """Optional hosted AI analysis with a deterministic offline fallback."""
    if not findings:
        return "No findings were returned by this scan. This does not prove the environment is secure."
    api_key = os.getenv("OPENAI_API_KEY")
    if api_key:
        try:
            from openai import OpenAI
            client = OpenAI(api_key=api_key)
            payload = [{"rule": f.rule_id, "severity": f.severity, "resource": f.resource,
                        "category": f.category, "evidence": f.evidence[:300],
                        "remediation": f.remediation} for f in findings[:30]]
            response = client.chat.completions.create(
                model=os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
                messages=[
                    {"role": "system", "content": "You are a defensive cloud security analyst. Use only supplied evidence. Do not claim exploitability or invent relationships. Give prioritized safe advice."},
                    {"role": "user", "content": f"Analyze these findings: {payload}"}
                ], temperature=0.2)
            return response.choices[0].message.content or _fallback(findings)
        except Exception as exc:
            return f"AI provider unavailable ({exc}). Showing deterministic analysis instead.\n\n" + _fallback(findings)
    return _fallback(findings)


def _fallback(findings):
    rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
    lines = ["## Security analyst summary", ""]
    for f in sorted(findings, key=lambda x: rank.get(x.severity, 0), reverse=True)[:12]:
        lines.append(f"- **{f.severity} — {f.title}** on `{f.resource}`. {f.description} Next step: {f.remediation}")
    lines += ["", "This is rule-based triage, not proof of a breach or a substitute for a full cloud security review."]
    return "\n".join(lines)


def generate_fix(finding):
    """Generate a finding-specific proposal. It never writes files or applies cloud changes."""
    api_key = os.getenv("OPENAI_API_KEY")
    if api_key:
        try:
            from openai import OpenAI
            client = OpenAI(api_key=api_key)
            response = client.chat.completions.create(
                model=os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
                messages=[
                    {"role": "system", "content": "Generate a minimal defensive Terraform remediation proposal. Do not invent names, ARNs, ports or CIDRs. Use obvious placeholders where needed. Never include terraform apply commands. Include validation steps."},
                    {"role": "user", "content": f"Rule: {finding.rule_id}\nTitle: {finding.title}\nResource: {finding.resource}\nEvidence: {finding.evidence[:500]}\nRecommendation: {finding.remediation}"}
                ], temperature=0.1)
            result = response.choices[0].message.content
            if result:
                return result + "\n\nIMPORTANT: Review placeholders and dependencies. This proposal has not been applied."
        except Exception:
            pass
    return _template_fix(finding)


def _template_fix(f):
    templates = {
        "AWS-S3-001": '''# Add/verify this block for the affected bucket.
resource "aws_s3_bucket_public_access_block" "secure" {
  bucket                  = aws_s3_bucket.REPLACE_WITH_BUCKET.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
# Also remove public ACL grants from the bucket and its objects.''',
        "AWS-S3-002": '''resource "aws_s3_bucket_public_access_block" "secure" {
  bucket                  = aws_s3_bucket.REPLACE_WITH_BUCKET.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}''',
        "AWS-EC2-001": '''# Replace 0.0.0.0/0 and/or ::/0 with approved trusted CIDR ranges.
# Restrict from_port/to_port to the minimum required ports.
cidr_blocks = ["REPLACE_WITH_APPROVED_CIDR"]''',
        "AWS-IAM-001": '''# Replace wildcard Action and Resource with least-privilege values.
# Example placeholders:
# actions   = ["service:SpecificReadAction"]
# resources = ["arn:aws:service:REGION:ACCOUNT:resource/NAME"]''',
        "AWS-RDS-001": '''# In the affected aws_db_instance:
publicly_accessible = false
storage_encrypted   = true
# Also verify subnet routing and restrict DB security-group sources.''',
        "AWS-EBS-001": '''# In the affected aws_ebs_volume:
encrypted = true
# Existing volumes may require a snapshot/copy/migration plan.''',
        "AWS-LOG-001": '''# In the affected aws_cloudtrail:
enable_logging = true
# Verify multi-region coverage, log-file validation and protected log storage.''',
    }
    proposal = templates.get(f.rule_id, "# No automatic template exists.\n# " + f.remediation)
    return (proposal + "\n\n## Validation checklist\n"
            "1. Review the exact resource and all placeholders.\n"
            "2. Run terraform fmt and terraform validate in a safe branch/workspace.\n"
            "3. Review the plan for unintended replacements or outages.\n"
            "4. Re-scan and independently verify the cloud control.\n\n"
            "This is a proposal only. BreachMap does not apply changes.")
