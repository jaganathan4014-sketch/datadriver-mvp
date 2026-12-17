from flask import Flask, render_template_string, request, redirect, url_for, session
import boto3

app = Flask(__name__)
app.secret_key = "datadriver-real-scanner"

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>DD — DataDriver | Real AWS FinOps & DPDP Scanner</title>
    <script src="https://tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-100 font-sans min-h-screen">
    {% if not session.get('company') %}
    <div class="flex items-center justify-center min-h-screen px-4">
        <div class="bg-slate-900 border border-slate-800 p-8 rounded-2xl shadow-2xl w-full max-w-md">
            <h1 class="text-3xl font-extrabold text-sky-400 text-center">🛡️ DD — DataDriver</h1>
            <p class="text-slate-400 text-sm text-center mt-1 mb-6">Real-Time AWS Cost & DPDP Security Scanner</p>
            <form method="POST" action="/login" class="space-y-4">
                <input type="text" name="company" required placeholder="Company Name" class="w-full px-4 py-2 rounded-lg bg-slate-800 border border-slate-700">
                <input type="email" name="email" required placeholder="Work Email" class="w-full px-4 py-2 rounded-lg bg-slate-800 border border-slate-700">
                <input type="password" name="password" required placeholder="Password" class="w-full px-4 py-2 rounded-lg bg-slate-800 border border-slate-700">
                <button type="submit" class="w-full bg-sky-500 hover:bg-sky-600 text-slate-950 font-bold py-2.5 rounded-lg">Login →</button>
            </form>
        </div>
    </div>
    {% else %}
    <nav class="bg-slate-900 border-b border-slate-800 px-6 py-4 flex justify-between items-center">
        <span class="text-xl font-extrabold text-sky-400">🛡️ DD — DataDriver ({{ session['company'] }})</span>
        <a href="/logout" class="text-sm text-slate-400 hover:text-white">Logout</a>
    </nav>

    <div class="max-w-5xl mx-auto p-6">
        <div class="bg-slate-900 border border-slate-800 p-6 rounded-xl mb-6">
            <h2 class="text-lg font-bold mb-1">Connect Real AWS Account (Read-Only Keys)</h2>
            <p class="text-slate-400 text-xs mb-4">Scans live EC2 instances, unused storage, open ports, and Indian DPDP S3 region compliance.</p>
            <form method="POST" action="/scan" class="grid grid-cols-1 md:grid-cols-4 gap-3">
                <input type="password" name="access_key" required placeholder="AWS Access Key ID" class="bg-slate-800 border border-slate-700 px-3 py-2 rounded-lg text-sm">
                <input type="password" name="secret_key" required placeholder="AWS Secret Access Key" class="bg-slate-800 border border-slate-700 px-3 py-2 rounded-lg text-sm">
                <select name="region" class="bg-slate-800 border border-slate-700 px-3 py-2 rounded-lg text-sm">
                    <option value="ap-south-1">ap-south-1 (Mumbai)</option>
                    <option value="ap-south-2">ap-south-2 (Hyderabad)</option>
                    <option value="us-east-1">us-east-1 (N. Virginia)</option>
                </select>
                <button type="submit" class="bg-sky-500 hover:bg-sky-600 text-slate-950 font-bold px-4 py-2 rounded-lg">🚀 Scan Real AWS</button>
            </form>
        </div>

        {% if error_msg %}
        <div class="bg-rose-950 border border-rose-500 text-rose-300 px-4 py-3 rounded-lg mb-6">⚠️ {{ error_msg }}</div>
        {% endif %}

        {% if findings is not none %}
        <div class="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
            <div class="bg-slate-900 border border-slate-800 p-5 rounded-xl">
                <p class="text-slate-400 text-xs">REAL MONTHLY SAVINGS</p>
                <p class="text-2xl font-extrabold text-emerald-400 mt-1">₹{{ "{:,}".format(savings) }}</p>
            </div>
            <div class="bg-slate-900 border border-slate-800 p-5 rounded-xl">
                <p class="text-slate-400 text-xs">SECURITY & DPDP RISKS</p>
                <p class="text-2xl font-extrabold text-rose-400 mt-1">{{ findings|length }}</p>
            </div>
            <div class="bg-slate-900 border border-slate-800 p-5 rounded-xl">
                <p class="text-slate-400 text-xs">🇮🇳 DPDP COMPLIANCE SCORE</p>
                <p class="text-2xl font-extrabold text-amber-400 mt-1">{{ dpdp_score }} / 100</p>
            </div>
        </div>

        <div class="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
            <div class="px-6 py-4 border-b border-slate-800 font-bold">🔍 Real AWS Scan Findings</div>
            {% if findings|length == 0 %}
            <div class="p-6 text-emerald-400 font-semibold">🎉 Clean! No cost leaks or DPDP violations found in your AWS account.</div>
            {% else %}
            <div class="divide-y divide-slate-800">
                {% for f in findings %}
                <div class="p-5 flex justify-between items-center">
                    <div>
                        <span class="text-xs font-bold px-2 py-0.5 rounded bg-rose-950 text-rose-400">{{ f.severity }}</span>
                        <span class="text-xs font-semibold text-sky-400 ml-2">{{ f.category }}</span>
                        <p class="font-semibold mt-1">{{ f.resource }} — {{ f.issue }}</p>
                        <code class="text-xs text-slate-400 bg-slate-950 px-2 py-1 rounded mt-2 inline-block">{{ f.cmd }}</code>
                    </div>
                    {% if f.savings > 0 %}
                    <span class="text-emerald-400 font-bold text-sm">Save ₹{{ "{:,}".format(f.savings) }}/mo</span>
                    {% endif %}
                </div>
                {% endfor %}
            </div>
            {% endif %}
        </div>
        {% endif %}
    </div>
    {% endif %}
</body>
</html>
"""

def scan_aws(ak, sk, region):
    results = []
    sess = boto3.Session(aws_access_key_id=ak, aws_secret_access_key=sk, region_name=region)
    ec2 = sess.client("ec2")
    s3 = sess.client("s3")

    for r in ec2.describe_instances(Filters=[{"Name": "instance-state-name", "Values": ["running"]}])["Reservations"]:
        for inst in r["Instances"]:
            results.append({
                "category": "FinOps (Running Server)",
                "resource": f"{inst['InstanceId']} ({inst['InstanceType']})",
                "issue": "Active EC2 instance running—verify if idle",
                "severity": "MEDIUM",
                "savings": 2500,
                "cmd": f"aws ec2 stop-instances --instance-ids {inst['InstanceId']} --region {region}"
            })

    for v in ec2.describe_volumes(Filters=[{"Name": "status", "Values": ["available"]}])["Volumes"]:
        results.append({
            "category": "FinOps (Cost Leak)",
            "resource": v["VolumeId"],
            "issue": f"Unattached EBS storage ({v['Size']} GB) wasting money",
            "severity": "HIGH",
            "savings": v["Size"] * 8,
            "cmd": f"aws ec2 delete-volume --volume-id {v['VolumeId']} --region {region}"
        })

    for sg in ec2.describe_security_groups()["SecurityGroups"]:
        for perm in sg.get("IpPermissions", []):
            port = perm.get("FromPort")
            if port in:
                for ip in perm.get("IpRanges", []):
                    if ip.get("CidrIp") == "0.0.0.0/0":
                        results.append({
                            "category": "Cloud Security",
                            "resource": sg["GroupId"],
                            "issue": f"Port {port} open publicly to 0.0.0.0/0",
                            "severity": "CRITICAL",
                            "savings": 0,
                            "cmd": f"aws ec2 revoke-security-group-ingress --group-id {sg['GroupId']} --protocol tcp --port {port} --cidr 0.0.0.0/0"
                        })

    for b in s3.list_buckets()["Buckets"]:
        name = b["Name"]
        loc = s3.get_bucket_location(Bucket=name)["LocationConstraint"] or "us-east-1"
        if loc not in ["ap-south-1", "ap-south-2"]:
            results.append({
                "category": "DPDP Compliance",
                "resource": f"s3://{name}",
                "issue": f"Data stored in '{loc}' (Outside India) — DPDP Risk",
                "severity": "CRITICAL",
                "savings": 0,
                "cmd": f"aws s3 mb s3://{name}-india --region ap-south-1"
            })
    return results

@app.route("/")
def home():
    return render_template_string(HTML_TEMPLATE, findings=None)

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
    ak = request.form.get("access_key", "").strip()
    sk = request.form.get("secret_key", "").strip()
    region = request.form.get("region", "ap-south-1")
    try:
        findings = scan_aws(ak, sk, region)
        savings = sum(f["savings"] for f in findings)
        dpdp_issues = sum(1 for f in findings if f["category"] == "DPDP Compliance")
        dpdp_score = max(100 - (dpdp_issues * 30), 20)
        return render_template_string(HTML_TEMPLATE, findings=findings, savings=savings, dpdp_score=dpdp_score)
    except Exception as e:
        return render_template_string(HTML_TEMPLATE, findings=None, error_msg=f"AWS Error: {str(e)}")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
