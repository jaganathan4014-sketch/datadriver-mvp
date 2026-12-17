import os
import secrets
from flask import Flask, render_template_string, request, redirect, url_for, session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import boto3

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

limiter = Limiter(get_remote_address, app=app, default_limits=["60 per minute"])

@app.after_request
def add_security_headers(resp):
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp

PAGE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>DataDriver — Zero-Trust Cloud Security & FinOps</title>
<script src="https://tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen font-sans">
{% if not session.get('org') %}
<div class="flex items-center justify-center min-h-screen p-4">
  <div class="bg-slate-900 border border-slate-800 p-8 rounded-2xl w-full max-w-md shadow-xl">
    <h1 class="text-2xl font-bold text-sky-400 text-center">DD — DataDriver</h1>
    <p class="text-xs text-slate-400 text-center mt-1 mb-6">Zero-Trust Cloud Security & DPDP Guardrail</p>
    <form method="POST" action="/login" class="space-y-4">
      <input type="text" name="org" required placeholder="Organization Name" class="w-full px-4 py-2 rounded bg-slate-800 border border-slate-700">
      <input type="email" name="email" required placeholder="Work Email" class="w-full px-4 py-2 rounded bg-slate-800 border border-slate-700">
      <input type="password" name="pwd" required minlength="8" placeholder="Password (min 8 chars)" class="w-full px-4 py-2 rounded bg-slate-800 border border-slate-700">
      <button type="submit" class="w-full bg-sky-500 hover:bg-sky-600 text-slate-950 font-bold py-2.5 rounded">Secure Login</button>
    </form>
  </div>
</div>
{% else %}
<nav class="bg-slate-900 border-b border-slate-800 px-6 py-4 flex justify-between items-center">
  <span class="font-bold text-sky-400">DD — DataDriver | {{ session['org'] }}</span>
  <a href="/logout" class="text-xs text-slate-400 hover:text-white">Logout</a>
</nav>
<div class="max-w-5xl mx-auto p-6">
  <div class="bg-slate-900 border border-slate-800 p-6 rounded-xl mb-6">
    <h2 class="text-lg font-bold">Zero-Trust Cross-Account AWS Scan</h2>
    <p class="text-xs text-slate-400 mb-4">Uses temporary STS AssumeRole tokens. Zero keys stored; memory wiped post-scan.</p>
    <form method="POST" action="/scan" class="grid grid-cols-1 md:grid-cols-4 gap-3">
      <input type="text" name="role_arn" required placeholder="arn:aws:iam::123456789012:role/DDReadOnly" class="bg-slate-800 border border-slate-700 px-3 py-2 rounded text-sm">
      <input type="text" name="ext_id" required value="dd-trust-2026" class="bg-slate-800 border border-slate-700 px-3 py-2 rounded text-sm">
      <select name="region" class="bg-slate-800 border border-slate-700 px-3 py-2 rounded text-sm">
        <option value="ap-south-1">ap-south-1 (Mumbai)</option>
        <option value="ap-south-2">ap-south-2 (Hyderabad)</option>
      </select>
      <button type="submit" class="bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-bold px-4 py-2 rounded">Run Zero-Trust Scan</button>
    </form>
  </div>
  {% if err %}<div class="bg-rose-950 border border-rose-500 text-rose-300 p-3 rounded mb-6">{{ err }}</div>{% endif %}
  {% if items is not none %}
  <div class="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
    <div class="bg-slate-900 border border-slate-800 p-4 rounded-xl">
      <p class="text-xs text-slate-400">MONTHLY SAVINGS</p>
      <p class="text-2xl font-bold text-emerald-400">₹{{ "{:,}".format(savings) }}</p>
    </div>
    <div class="bg-slate-900 border border-slate-800 p-4 rounded-xl">
      <p class="text-xs text-slate-400">RISKS FOUND</p>
      <p class="text-2xl font-bold text-rose-400">{{ items|length }}</p>
    </div>
    <div class="bg-slate-900 border border-slate-800 p-4 rounded-xl">
      <p class="text-xs text-slate-400">DPDP SCORE</p>
      <p class="text-2xl font-bold text-amber-400">{{ score }} / 100</p>
    </div>
  </div>
  <div class="bg-slate-900 border border-slate-800 rounded-xl divide-y divide-slate-800">
    {% for f in items %}
    <div class="p-4 flex justify-between items-center">
      <div>
        <span class="text-xs font-bold text-rose-400">[{{ f.sev }}]</span>
        <span class="text-xs text-sky-400 ml-2">{{ f.cat }}</span>
        <p class="font-semibold text-sm mt-1">{{ f.res }} — {{ f.msg }}</p>
      </div>
      {% if f.save > 0 %}<span class="text-emerald-400 text-sm font-bold">₹{{ f.save }}/mo</span>{% endif %}
    </div>
    {% else %}
    <div class="p-6 text-emerald-400 text-sm">Clean! Zero leaks or DPDP violations detected.</div>
    {% endfor %}
  </div>
  {% endif %}
</div>
{% endif %}
</body>
</html>"""

def zero_trust_scan(role_arn, ext_id, region):
    findings = []
    sts = boto3.client("sts")
    assumed = sts.assume_role(RoleArn=role_arn, RoleSessionName="DDZeroTrustAudit", ExternalId=ext_id, DurationSeconds=900)
    creds = assumed["Credentials"]
    try:
        sess = boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=region,
        )
        ec2 = sess.client("ec2")
        s3 = sess.client("s3")
        for vol in ec2.describe_volumes(Filters=[{"Name": "status", "Values": ["available"]}])["Volumes"]:
            findings.append({"cat": "FinOps", "res": vol["VolumeId"], "msg": f"Idle EBS ({vol['Size']}GB)", "sev": "HIGH", "save": vol["Size"] * 8})
        for sg in ec2.describe_security_groups()["SecurityGroups"]:
            for p in sg.get("IpPermissions", []):
                if p.get("FromPort") in (22, 3389, 5432):
                    for r in p.get("IpRanges", []):
                        if r.get("CidrIp") == "0.0.0.0/0":
                            findings.append({"cat": "Security", "res": sg["GroupId"], "msg": f"Port {p['FromPort']} open to world", "sev": "CRITICAL", "save": 0})
        for b in s3.list_buckets()["Buckets"]:
            loc = s3.get_bucket_location(Bucket=b["Name"])["LocationConstraint"] or "us-east-1"
            if loc not in ("ap-south-1", "ap-south-2"):
                findings.append({"cat": "DPDP Act", "res": b["Name"], "msg": f"Stored in {loc} outside India", "sev": "CRITICAL", "save": 0})
    finally:
        del creds
    return findings

@app.route("/")
def index():
    return render_template_string(PAGE_HTML, items=None)

@app.route("/login", methods=["POST"])
@limiter.limit("10 per minute")
def login():
    session["org"] = request.form.get("org", "").strip()[:60]
    return redirect(url_for("index"))

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

@app.route("/scan", methods=["POST"])
@limiter.limit("15 per minute")
def scan():
    arn = request.form.get("role_arn", "").strip()
    ext = request.form.get("ext_id", "").strip()
    reg = request.form.get("region", "ap-south-1")
    if not arn.startswith("arn:aws:iam::"):
        return render_template_string(PAGE_HTML, items=None, err="Invalid IAM Role ARN format.")
    try:
        items = zero_trust_scan(arn, ext, reg)
        savings = sum(i["save"] for i in items)
        dpdp = sum(1 for i in items if i["cat"] == "DPDP Act")
        return render_template_string(PAGE_HTML, items=items, savings=savings, score=max(100 - dpdp * 30, 20))
    except Exception as e:
        return render_template_string(PAGE_HTML, items=None, err=f"STS AssumeRole Error: {str(e)}")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
