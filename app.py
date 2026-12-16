from flask import Flask, render_template_string, request, redirect, url_for, session

app = Flask(__name__)
app.secret_key = "datadriver-secret-key"

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>DD — DataDriver | Autonomous Cloud FinOps & DPDP Guardrail</title>
    <script src="https://tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-100 font-sans min-h-screen">
    {% if not session.get('company') %}
    <div class="flex items-center justify-center min-h-screen px-4">
        <div class="bg-slate-900 border border-slate-800 p-8 rounded-2xl shadow-2xl w-full max-w-md">
            <div class="text-center mb-6">
                <h1 class="text-3xl font-extrabold text-sky-400">🛡️ DD — DataDriver</h1>
                <p class="text-slate-400 text-sm mt-1">Autonomous AI FinOps, Cloud Security & DPDP Guardrail</p>
            </div>
            <form method="POST" action="/login" class="space-y-4">
                <div>
                    <label class="block text-sm text-slate-300 mb-1">Company Name</label>
                    <input type="text" name="company" required placeholder="e.g., Zoho / Fintech Corp" class="w-full px-4 py-2 rounded-lg bg-slate-800 border border-slate-700">
                </div>
                <div>
                    <label class="block text-sm text-slate-300 mb-1">Work Email</label>
                    <input type="email" name="email" required placeholder="cto@company.com" class="w-full px-4 py-2 rounded-lg bg-slate-800 border border-slate-700">
                </div>
                <div>
                    <label class="block text-sm text-slate-300 mb-1">Password</label>
                    <input type="password" name="password" required placeholder="••••••••" class="w-full px-4 py-2 rounded-lg bg-slate-800 border border-slate-700">
                </div>
                <button type="submit" class="w-full bg-sky-500 hover:bg-sky-600 text-slate-950 font-bold py-2.5 rounded-lg">Login to Workspace →</button>
            </form>
        </div>
    </div>
    {% else %}
    <nav class="bg-slate-900 border-b border-slate-800 px-6 py-4 flex justify-between items-center">
        <div class="flex items-center space-x-3">
            <span class="text-2xl font-extrabold text-sky-400">🛡️ DD — DataDriver</span>
            <span class="bg-slate-800 text-sky-300 text-xs px-3 py-1 rounded-full border border-slate-700">Workspace: {{ session['company'] }}</span>
        </div>
        <a href="/logout" class="text-sm text-slate-400 hover:text-white">Logout</a>
    </nav>

    <div class="max-w-6xl mx-auto p-6">
        <div class="bg-slate-900 border border-slate-800 p-6 rounded-xl mb-6 flex justify-between items-center">
            <div>
                <h2 class="text-xl font-bold">Zero-Trust Cloud & AI Infrastructure Scanner</h2>
                <p class="text-slate-400 text-sm">Audits AWS Cost Leaks, Indian DPDP Act Data Residency, and AI Guardrails</p>
            </div>
            <form method="POST" action="/scan">
                <button type="submit" class="bg-sky-500 hover:bg-sky-600 text-slate-950 font-bold px-5 py-2 rounded-lg">🚀 Run Autonomous Scan</button>
            </form>
        </div>

        {% if fixed_msg %}
        <div class="bg-emerald-950 border border-emerald-500 text-emerald-300 px-4 py-3 rounded-lg mb-6">
            ✅ {{ fixed_msg }}
        </div>
        {% endif %}

        {% if findings %}
        <div class="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
            <div class="bg-slate-900 border border-slate-800 p-5 rounded-xl">
                <p class="text-slate-400 text-xs uppercase">Monthly Savings Found</p>
                <p class="text-2xl font-extrabold text-emerald-400 mt-1">₹{{ "{:,}".format(savings) }}</p>
            </div>
            <div class="bg-slate-900 border border-slate-800 p-5 rounded-xl">
                <p class="text-slate-400 text-xs uppercase">Annualized ROI</p>
                <p class="text-2xl font-extrabold text-sky-400 mt-1">₹{{ "{:,}".format(savings * 12) }}</p>
            </div>
            <div class="bg-slate-900 border border-slate-800 p-5 rounded-xl">
                <p class="text-slate-400 text-xs uppercase">Critical Security Risks</p>
                <p class="text-2xl font-extrabold text-rose-400 mt-1">{{ critical_count }}</p>
            </div>
            <div class="bg-slate-900 border border-slate-800 p-5 rounded-xl">
                <p class="text-slate-400 text-xs uppercase">🇮🇳 DPDP Compliance Score</p>
                <p class="text-2xl font-extrabold text-amber-400 mt-1">68 / 100</p>
            </div>
        </div>

        <div class="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
            <div class="px-6 py-4 border-b border-slate-800 font-bold">🔍 Audit Findings & 1-Click Auto-Healing</div>
            <div class="divide-y divide-slate-800">
                {% for f in findings %}
                <div class="p-5 flex justify-between items-center">
                    <div>
                        <span class="text-xs font-bold px-2 py-0.5 rounded bg-rose-950 text-rose-400">{{ f.severity }}</span>
                        <span class="text-xs font-semibold text-sky-400 ml-2">{{ f.category }}</span>
                        <p class="font-semibold mt-1">{{ f.issue }}</p>
                        <code class="text-xs text-slate-400 bg-slate-950 px-2 py-1 rounded mt-2 inline-block">{{ f.cmd }}</code>
                    </div>
                    <form method="POST" action="/fix">
                        <input type="hidden" name="resource" value="{{ f.resource }}">
                        <button type="submit" class="bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold px-4 py-2 rounded-lg">⚡ 1-Click Auto-Fix</button>
                    </form>
                </div>
                {% endfor %}
            </div>
        </div>
        {% endif %}
    </div>
    {% endif %}
</body>
</html>
"""

DEMO_FINDINGS = [
    {"category": "FinOps (Cost Leak)", "resource": "i-08a92bc41f", "issue": "Idle AI Training Instance (<2% GPU usage for 9 days)", "severity": "HIGH", "savings": 42500, "cmd": "aws ec2 stop-instances --instance-ids i-08a92bc41f"},
    {"category": "DPDP Compliance", "resource": "s3://customer-kyc-docs-prod", "issue": "Indian User PII stored in us-east-1 (Outside India Region)", "severity": "CRITICAL", "savings": 0, "cmd": "aws s3 sync s3://customer-kyc-docs-prod s3://kyc-mumbai-dpdp --region ap-south-1"},
    {"category": "Cloud Security", "resource": "sg-0912ff88a", "issue": "Port 22 (SSH) & Port 5432 open to 0.0.0.0/0", "severity": "CRITICAL", "savings": 0, "cmd": "aws ec2 revoke-security-group-ingress --group-id sg-0912ff88a --port 22 --cidr 0.0.0.0/0"},
    {"category": "AI Guardrail (AI-SPM)", "resource": "bedrock-prod-bot", "issue": "No PII Redaction filter enabled on LLM API output", "severity": "HIGH", "savings": 12800, "cmd": "aws bedrock apply-guardrail --guardrail-identifier dd-dpdp-pii-filter"}
]

@app.route("/")
def home():
    return render_template_string(HTML_TEMPLATE)

@app.route("/login", methods=["POST"])
def login():
    session["company"] = request.form.get("company")
    return redirect(url_for("home"))

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))

@app.route("/scan", methods=["POST"])
def scan():
    savings = sum(f["savings"] for f in DEMO_FINDINGS)
    critical_count = sum(1 for f in DEMO_FINDINGS if f["severity"] == "CRITICAL")
    return render_template_string(HTML_TEMPLATE, findings=DEMO_FINDINGS, savings=savings, critical_count=critical_count)

@app.route("/fix", methods=["POST"])
def fix():
    res = request.form.get("resource")
    savings = sum(f["savings"] for f in DEMO_FINDINGS)
    critical_count = sum(1 for f in DEMO_FINDINGS if f["severity"] == "CRITICAL")
    return render_template_string(HTML_TEMPLATE, findings=DEMO_FINDINGS, savings=savings, critical_count=critical_count, fixed_msg=f"Auto-Healed! Remediation executed safely for {res}.")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
