from breachmap.scanner import scan_json_data, scan_terraform_text
from breachmap.analysis import compare_findings, build_attack_paths
from breachmap.rules import risk_score

def test_json_detects_public_s3_and_open_sg():
    result = scan_json_data({"resources": [
        {"type":"aws_s3_bucket_acl","name":"b","acl":"public-read"},
        {"type":"aws_security_group","name":"sg","cidr":"0.0.0.0/0"}
    ]})
    ids = {f.rule_id for f in result.findings}
    assert "AWS-S3-001" in ids
    assert "AWS-EC2-001" in ids

def test_risk_score_is_bounded():
    result = scan_json_data({"resources":[{"type":"aws_s3_bucket_acl","acl":"public-read"}]})
    assert 0 <= risk_score(result.findings) <= 100

def test_verification_diff():
    before = scan_json_data({"resources":[{"type":"aws_s3_bucket_acl","acl":"public-read"}]}).findings
    after = scan_json_data({"resources":[{"type":"aws_s3_bucket_acl","acl":"private"}]}).findings
    diff = compare_findings(before, after)
    assert diff["resolved"]
    assert diff["verified"]

def test_attack_graph_has_nodes():
    findings = scan_json_data({"resources":[
        {"type":"aws_security_group","cidr":"0.0.0.0/0"},
        {"type":"aws_db_instance","publicly_accessible":True}
    ]}).findings
    graph = build_attack_paths(findings)
    assert len(graph["nodes"]) == len(findings)

def test_terraform_parser_if_installed():
    try:
        import hcl2
    except ImportError:
        return
    text = 'resource "aws_s3_bucket_acl" "x" { bucket = "x" acl = "public-read" }'
    result = scan_terraform_text(text)
    assert any(f.rule_id == "AWS-S3-001" for f in result.findings)


def test_attack_path_hypothesis_links_network_and_data():
    findings = scan_json_data({"resources": [
        {"type":"aws_security_group","name":"web","cidr":"0.0.0.0/0"},
        {"type":"aws_db_instance","name":"db","publicly_accessible":True}
    ]}).findings
    graph = build_attack_paths(findings)
    assert graph["paths"]
    assert graph["paths"][0]["validation_required"] is True

def test_fix_generator_returns_specific_guidance():
    from breachmap.ai_assistant import generate_fix
    finding = scan_json_data({"resources":[
        {"type":"aws_s3_bucket_acl","name":"bucket","acl":"public-read"}
    ]}).findings[0]
    proposal = generate_fix(finding)
    assert "block_public_acls" in proposal
    assert "BreachMap does not apply changes" in proposal



def test_json_security_group_egress_does_not_trigger_ingress_finding():
    result = scan_json_data({"resources": [
        {"type": "aws_security_group", "name": "outbound-only",
         "egress": [{"cidr_blocks": ["0.0.0.0/0"]}]}
    ]})
    assert "AWS-EC2-001" not in {f.rule_id for f in result.findings}


def test_json_security_group_open_ingress_is_detected():
    result = scan_json_data({"resources": [
        {"type": "aws_security_group", "name": "web",
         "ingress": [{"cidr_blocks": ["0.0.0.0/0"]}]}
    ]})
    assert "AWS-EC2-001" in {f.rule_id for f in result.findings}


def test_markdown_report_uses_real_line_breaks():
    from breachmap.reporting import markdown_report
    report = markdown_report([], 0, "test")
    assert "\\n" not in report
    assert "\n\n**Source:**" in report


def test_invalid_json_returns_scan_error_instead_of_raising():
    from breachmap.scanner import scan_content
    result = scan_content('{"resources": [', "broken.json")
    assert result.findings == []
    assert result.errors


def test_terraform_security_group_egress_does_not_trigger_ingress_finding():
    from breachmap.scanner import _scan_tf_resource
    findings = []
    _scan_tf_resource("aws_security_group", "outbound_only",
                      {"egress": [{"cidr_blocks": ["0.0.0.0/0"]}]},
                      "test.tf", findings)
    assert "AWS-EC2-001" not in {f.rule_id for f in findings}


def test_terraform_security_group_open_ingress_is_detected():
    from breachmap.scanner import _scan_tf_resource
    findings = []
    _scan_tf_resource("aws_security_group", "web",
                      {"ingress": [{"cidr_blocks": ["0.0.0.0/0"]}]},
                      "test.tf", findings)
    assert "AWS-EC2-001" in {f.rule_id for f in findings}


def test_aws_scanner_detects_service_wildcard_iam_permission(monkeypatch):
    import sys
    from types import SimpleNamespace
    from breachmap.aws_scanner import scan_aws

    class FakeClient:
        def __init__(self, service):
            self.service = service
        def list_buckets(self): return {"Buckets": []}
        def describe_security_groups(self): return {"SecurityGroups": []}
        def list_policies(self, Scope):
            return {"Policies": [{"Arn": "arn:aws:iam::123456789012:policy/Test", "PolicyName": "Test"}]}
        def get_policy(self, PolicyArn):
            return {"Policy": {"DefaultVersionId": "v1"}}
        def get_policy_version(self, PolicyArn, VersionId):
            return {"PolicyVersion": {"Document": {"Statement": {
                "Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::demo/*"
            }}}}
        def describe_db_instances(self): return {"DBInstances": []}
        def describe_trails(self, includeShadowTrails): return {"trailList": []}

    class FakeSession:
        def __init__(self, **kwargs): pass
        def client(self, service): return FakeClient(service)

    monkeypatch.setitem(sys.modules, "boto3", SimpleNamespace(Session=FakeSession))
    result = scan_aws(region="us-east-1")
    assert "AWS-IAM-001" in {finding.rule_id for finding in result.findings}


def test_aws_scanner_does_not_flag_deny_wildcard_iam_statement(monkeypatch):
    import sys
    from types import SimpleNamespace
    from breachmap.aws_scanner import scan_aws

    class FakeClient:
        def list_buckets(self): return {"Buckets": []}
        def describe_security_groups(self): return {"SecurityGroups": []}
        def list_policies(self, Scope):
            return {"Policies": [{"Arn": "arn:aws:iam::123456789012:policy/Test", "PolicyName": "Test"}]}
        def get_policy(self, PolicyArn): return {"Policy": {"DefaultVersionId": "v1"}}
        def get_policy_version(self, PolicyArn, VersionId):
            return {"PolicyVersion": {"Document": {"Statement": {
                "Effect": "Deny", "Action": "*", "Resource": "*"
            }}}}
        def describe_db_instances(self): return {"DBInstances": []}
        def describe_trails(self, includeShadowTrails): return {"trailList": []}

    class FakeSession:
        def __init__(self, **kwargs): pass
        def client(self, service): return FakeClient()

    monkeypatch.setitem(sys.modules, "boto3", SimpleNamespace(Session=FakeSession))
    result = scan_aws(region="us-east-1")
    assert "AWS-IAM-001" not in {finding.rule_id for finding in result.findings}


def test_github_changed_file_parser_uses_nul_delimiters():
    from types import SimpleNamespace
    from scripts.github_pr_scan import changed_files
    calls = []
    def fake_run(args, **kwargs):
        calls.append(args)
        return SimpleNamespace(stdout=b"infra/main.tf\0folder/name with spaces.json\0README.md\0")
    assert changed_files("base", "head", fake_run) == [
        "infra/main.tf", "folder/name with spaces.json", "README.md"
    ]
    assert "-z" in calls[0]


def test_github_blob_reader_uses_argument_list_and_utf8():
    from types import SimpleNamespace
    from scripts.github_pr_scan import read_blob
    def fake_run(args, **kwargs):
        assert args == ["git", "show", "abc123:infra/main.tf"]
        return SimpleNamespace(stdout=b'resource "aws_s3_bucket" "x" {}')
    assert read_blob("abc123", "infra/main.tf", fake_run).startswith("resource")


def test_github_blob_reader_rejects_unsafe_paths():
    import pytest
    from scripts.github_pr_scan import read_blob
    with pytest.raises(ValueError):
        read_blob("abc123", "-option.tf", lambda *a, **k: None)


def test_github_pr_scan_reads_changed_iac_from_git_as_data(tmp_path):
    import subprocess
    from scripts.github_pr_scan import scan_changed_files

    def git(*args):
        return subprocess.run(["git", *args], cwd=tmp_path, check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    git("init", "-q")
    git("config", "user.email", "test@example.invalid")
    git("config", "user.name", "BreachMap Test")
    (tmp_path / "README.md").write_text("base", encoding="utf-8")
    git("add", "README.md")
    git("commit", "-qm", "base")
    base = git("rev-parse", "HEAD").stdout.decode().strip()
    (tmp_path / "config.json").write_text(
        '{"resources":[{"type":"aws_s3_bucket_acl","name":"demo","acl":"public-read"}]}',
        encoding="utf-8")
    (tmp_path / "README.md").write_text("changed", encoding="utf-8")
    git("add", "README.md", "config.json")
    git("commit", "-qm", "PR changes")
    head = git("rev-parse", "HEAD").stdout.decode().strip()

    findings, warnings, changed_count, scanned_count = scan_changed_files(
        base, head, runner=lambda args, **kw: subprocess.run(args, cwd=tmp_path, **kw))
    assert changed_count == 2
    assert scanned_count == 1
    assert not warnings
    assert "AWS-S3-001" in {finding.rule_id for finding in findings}
