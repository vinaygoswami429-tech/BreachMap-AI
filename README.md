🛡️ BreachMap AI

Cloud Security Scanner | Attack Path Intelligence | Automated Remediation Guidance

Don't just detect cloud weaknesses. Understand potential attack paths, prioritize risks, and verify remediation.

BreachMap AI is a Python-based cloud security assessment platform that helps identify infrastructure misconfigurations, understand potential security attack paths, prioritize risks, and generate remediation recommendations through an interactive dashboard.

---

🚀 Key Features

1. Cloud Security Scanning

- Read-only AWS security assessment using Boto3.
- S3 public access and ACL checks.
- Security group ingress analysis.
- IAM policy risk checks.
- RDS exposure and encryption checks.
- CloudTrail logging checks.

2. Infrastructure-as-Code Scanning

- Terraform (".tf") scanning.
- HCL (".hcl") scanning.
- JSON configuration scanning.
- Detection of common cloud security misconfigurations.

3. Attack Path Intelligence

- Identifies potential relationships between security findings.
- Builds heuristic attack-path hypotheses.
- Prioritizes potential attack paths.
- Visualizes resource relationships.
- Provides validation notes.

4. AI Security Analyst

- Explains detected security issues.
- Provides offline rule-based explanations.
- Supports optional OpenAI-powered analysis.

5. AI Fix Generator

- Generates Terraform remediation proposals.
- Provides security improvement recommendations.
- Includes validation checklists.
- Does not automatically apply infrastructure changes.

6. Before/After Fix Verification

- Compares baseline and updated scans.
- Identifies resolved findings.
- Detects remaining issues.
- Reports newly introduced findings.

7. Risk Prioritization Engine

- Severity-based prioritization.
- Category-weighted risk scoring.
- Security findings and severity breakdown.

8. Security Reporting

- Downloadable PDF security reports.
- Markdown security reports.
- Evidence, findings, and remediation details.

9. GitHub Pull Request Integration

- GitHub Actions workflow for infrastructure file changes.
- Automated security scanning.
- Pull request findings comments.
- Configurable failure on critical/high findings.

---

🧰 Technology Stack

Technology| Purpose
Python| Core development
Streamlit| Interactive dashboard
Boto3| AWS integration
Terraform / HCL| Infrastructure scanning
OpenAI API| Optional AI analysis
NetworkX| Attack-path analysis
ReportLab| PDF report generation
Pytest| Automated testing
GitHub Actions| CI/CD integration

---

⚙️ Installation & Setup

Requirements

- Python 3.10 or newer
- Git
- Windows, macOS, or Linux

1. Clone the repository

git clone https://github.com/vinaygoswami429-tech/BreachMap-AI.git
cd BreachMap-AI

2. Create a virtual environment

python -m venv .venv

3. Activate the virtual environment

Windows PowerShell:

.venv\Scripts\Activate.ps1

If PowerShell blocks activation, run:

Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

Then activate again.

macOS / Linux:

source .venv/bin/activate

4. Install dependencies

python -m pip install --upgrade pip

python -m pip install -r requirements.txt

5. Launch the dashboard

python -m streamlit run app.py

Open the local Streamlit URL displayed in your terminal.

---

🧪 Testing

Run the automated test suite:

python -m pytest -q

Check Python compilation:

python -m compileall -q app.py breachmap scripts tests

Development test status: 20 tests passed in the reported local test run.

---

☁️ AWS Integration

BreachMap AI uses AWS SDK credentials through:

- AWS named profiles.
- Environment credentials.
- Attached IAM roles.

The AWS scanner is designed for read-only assessment.

Recommended permissions include:

- S3 bucket inspection.
- EC2 security group inspection.
- IAM policy inspection.
- RDS instance inspection.
- CloudTrail inspection.

Security recommendations:

- Use a dedicated read-only IAM identity.
- Test against a sandbox AWS account.
- Never commit AWS credentials or access keys to GitHub.
- Never grant unnecessary administrative permissions.

Live AWS scanning requires valid AWS credentials and appropriate permissions. Live AWS behavior must be verified separately.

---

🤖 Optional AI Configuration

AI-powered explanations are optional.

1. Copy ".env.example" to ".env".
2. Configure your "OPENAI_API_KEY".
3. Optionally configure "OPENAI_MODEL".
4. Start the Streamlit application.

The application also supports deterministic offline explanations without an API key.

Never commit ".env" or expose API credentials.

---

🔄 GitHub Pull Request Integration

The project includes a GitHub Actions workflow:

".github/workflows/breachmap-pr-scan.yml"

Its intended capabilities include:

- Scanning changed infrastructure files.
- Detecting security misconfigurations.
- Posting findings as pull request comments.
- Failing checks for configured critical/high findings.

Repository-level workflow execution and permissions should be verified separately.

---

🎯 Demonstration Workflow

1. Launch BreachMap AI.
2. Load the built-in insecure Terraform demo.
3. Review detected security findings.
4. Explore Attack Path Intelligence.
5. Generate remediation proposals.
6. Upload the corrected configuration.
7. Compare before and after results.
8. Download the PDF security report.

---

📁 Project Structure

BreachMap-AI/
│
├── .github/
│   └── workflows/
│       └── breachmap-pr-scan.yml
│
├── breachmap/
│   ├── __init__.py
│   ├── ai_assistant.py
│   ├── analysis.py
│   ├── aws_scanner.py
│   ├── models.py
│   ├── reporting.py
│   ├── rules.py
│   └── scanner.py
│
├── examples/
│   ├── insecure_demo.json
│   ├── insecure_demo.tf
│   └── secure_demo.tf
│
├── scripts/
│   └── github_pr_scan.py
│
├── tests/
│   ├── test_dashboard_boot.py
│   └── test_scanner.py
│
├── .env.example
├── .gitignore
├── app.py
├── README.md
└── requirements.txt

---

🔐 Security & Limitations

- AWS scanning is read-only.
- No automatic infrastructure remediation is performed.
- Static scanning does not replace full Terraform evaluation.
- Attack paths are heuristic hypotheses, not confirmed exploit chains.
- Risk scores are prioritization indicators, not breach probabilities.
- AI-generated recommendations require human review.
- Live AWS and hosted GitHub workflow behavior require separate verification.

BreachMap AI is a hackathon MVP and is not a certified enterprise security product.

---

🌟 Project Vision

BreachMap AI aims to move cloud security beyond simple misconfiguration detection by connecting risk analysis, explainable attack-path intelligence, remediation guidance, and verification into one unified workflow.

Built with Python for cloud security awareness, infrastructure analysis, and proactive risk reduction.

---

👨‍💻 Project Repository

GitHub: https://github.com/vinaygoswami429-tech/BreachMap-AI

Project: BreachMap AI

Domain: Cloud Security | Cybersecurity | Risk Intelligence

---

Built with Python and a focus on practical cloud security.


