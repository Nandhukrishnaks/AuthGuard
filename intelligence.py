"""
intelligence.py — AuthGuard Risk Intelligence Engine.

Turns raw findings ({test, result, severity, detail}) into decision-support
data:

  1. enrich_findings()      -> attaches OWASP Top 10 / CWE / MITRE ATT&CK /
                                business-asset / exploitability data to each
                                finding (purely additive, like plain_language.py)
  2. prioritize_findings()  -> ranks findings by a "what to fix first" score
                                (severity + exploitability + blast radius)
  3. build_attack_paths()   -> rule-based chaining: shows how multiple
                                findings combine into a realistic attack
  4. simulate_path()        -> turns an attack path into a safe, descriptive
                                step-by-step walkthrough (no real exploitation)

This module is 100% deterministic and requires no API key, so the "Security
Decision Platform" features always work out of the box. ai_advisor.py can
layer AI-generated prose on top of this data when GEMINI_API_KEY is set.
"""

from itertools import count

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "None", "Info"]
SEVERITY_WEIGHT = {"Critical": 40, "High": 25, "Medium": 12, "Low": 4, "None": 0, "Info": 0}

# ---------------------------------------------------------------------------
# 1. Threat-intelligence mapping table, keyed by scanner `test` name.
#
#    category      — internal bucket used for attack-path chaining
#    owasp         — OWASP Top 10 (2021) category
#    cwe           — most relevant Common Weakness Enumeration ID
#    mitre         — list of MITRE ATT&CK techniques an attacker would use
#    asset         — the business asset placed at risk
#    exploitability— 1 (needs a skilled/lucky attacker) .. 5 (trivial, automatable)
# ---------------------------------------------------------------------------
THREAT_MAP = {
    "SSL/TLS": {
        "category": "transport", "owasp": "A02:2021 – Cryptographic Failures",
        "cwe": "CWE-319", "mitre": [{"id": "T1040", "name": "Network Sniffing"}],
        "asset": "Data in transit (credentials, session tokens, PII)", "exploitability": 4,
    },
    "Cookie Security": {
        "category": "session", "owasp": "A07:2021 – Identification and Authentication Failures",
        "cwe": "CWE-614", "mitre": [{"id": "T1539", "name": "Steal Web Session Cookie"}],
        "asset": "User session / login state", "exploitability": 4,
    },
    "HTTP Method Bypass": {
        "category": "access_control", "owasp": "A05:2021 – Security Misconfiguration",
        "cwe": "CWE-650", "mitre": [{"id": "T1190", "name": "Exploit Public-Facing Application"}],
        "asset": "Backend data / application state", "exploitability": 3,
    },
    "Path Traversal": {
        "category": "traversal", "owasp": "A01:2021 – Broken Access Control",
        "cwe": "CWE-22", "mitre": [{"id": "T1083", "name": "File and Directory Discovery"}],
        "asset": "Server filesystem / source code / secrets", "exploitability": 4,
    },
    "Information Disclosure": {
        "category": "recon", "owasp": "A05:2021 – Security Misconfiguration",
        "cwe": "CWE-200", "mitre": [{"id": "T1592", "name": "Gather Victim Host Information"}],
        "asset": "Technical footprint (stack, versions, internals)", "exploitability": 3,
    },
    "CORS Misconfiguration": {
        "category": "cors", "owasp": "A05:2021 – Security Misconfiguration",
        "cwe": "CWE-942", "mitre": [{"id": "T1557", "name": "Adversary-in-the-Middle"}],
        "asset": "Cross-origin API data / authenticated responses", "exploitability": 4,
    },
    "Open Redirect": {
        "category": "redirect", "owasp": "A01:2021 – Broken Access Control",
        "cwe": "CWE-601", "mitre": [{"id": "T1566", "name": "Phishing"}],
        "asset": "Brand trust / user credentials via phishing", "exploitability": 3,
    },
    "Clickjacking": {
        "category": "clickjacking", "owasp": "A05:2021 – Security Misconfiguration",
        "cwe": "CWE-1021", "mitre": [{"id": "T1185", "name": "Browser Session Hijacking"}],
        "asset": "User-triggered actions (UI redress)", "exploitability": 2,
    },
    "Sensitive File Exposure": {
        "category": "disclosure", "owasp": "A05:2021 – Security Misconfiguration",
        "cwe": "CWE-538", "mitre": [{"id": "T1552", "name": "Unsecured Credentials"}],
        "asset": "Credentials, source code, infrastructure secrets", "exploitability": 5,
    },
    "Rate Limiting": {
        "category": "rate_limiting", "owasp": "A07:2021 – Identification and Authentication Failures",
        "cwe": "CWE-307", "mitre": [{"id": "T1110", "name": "Brute Force"}],
        "asset": "User accounts (credential stuffing / brute force)", "exploitability": 4,
    },
    "Direct Access Control": {
        "category": "access_control", "owasp": "A01:2021 – Broken Access Control",
        "cwe": "CWE-284", "mitre": [{"id": "T1190", "name": "Exploit Public-Facing Application"}],
        "asset": "Admin / internal functionality", "exploitability": 4,
    },
    "JWT Discovery": {
        "category": "jwt", "owasp": "A07:2021 – Identification and Authentication Failures",
        "cwe": "CWE-347", "mitre": [{"id": "T1528", "name": "Steal Application Access Token"}],
        "asset": "Authentication tokens / user identity", "exploitability": 3,
    },
    "OAuth Discovery": {
        "category": "oauth", "owasp": "A07:2021 – Identification and Authentication Failures",
        "cwe": "CWE-346", "mitre": [{"id": "T1528", "name": "Steal Application Access Token"}],
        "asset": "OAuth access tokens / third-party identity", "exploitability": 2,
    },
    "OAuth Endpoint Discovery": {
        "category": "oauth", "owasp": "A07:2021 – Identification and Authentication Failures",
        "cwe": "CWE-346", "mitre": [{"id": "T1528", "name": "Steal Application Access Token"}],
        "asset": "OAuth access tokens / third-party identity", "exploitability": 2,
    },
    "Implicit Flow Support": {
        "category": "oauth", "owasp": "A07:2021 – Identification and Authentication Failures",
        "cwe": "CWE-346", "mitre": [{"id": "T1528", "name": "Steal Application Access Token"}],
        "asset": "OAuth access tokens leaked via browser history/referrer", "exploitability": 3,
    },
    "PKCE Support": {
        "category": "oauth", "owasp": "A07:2021 – Identification and Authentication Failures",
        "cwe": "CWE-352", "mitre": [{"id": "T1528", "name": "Steal Application Access Token"}],
        "asset": "OAuth authorization code interception", "exploitability": 3,
    },
    "State Parameter": {
        "category": "oauth", "owasp": "A01:2021 – Broken Access Control",
        "cwe": "CWE-352", "mitre": [{"id": "T1204", "name": "User Execution"}],
        "asset": "OAuth login flow (CSRF)", "exploitability": 3,
    },
    "Session Token Discovery": {
        "category": "session", "owasp": "A07:2021 – Identification and Authentication Failures",
        "cwe": "CWE-384", "mitre": [{"id": "T1539", "name": "Steal Web Session Cookie"}],
        "asset": "User session / login state", "exploitability": 3,
    },
    "Session Lifecycle Coverage": {
        "category": "session", "owasp": "A07:2021 – Identification and Authentication Failures",
        "cwe": "CWE-613", "mitre": [{"id": "T1539", "name": "Steal Web Session Cookie"}],
        "asset": "User session / login state", "exploitability": 3,
    },
    "IDOR Surface": {
        "category": "access_control", "owasp": "A01:2021 – Broken Access Control",
        "cwe": "CWE-639", "mitre": [{"id": "T1078", "name": "Valid Accounts"}],
        "asset": "Other users' account data (horizontal escalation)", "exploitability": 4,
    },
    "Horizontal IDOR Signal": {
        "category": "access_control", "owasp": "A01:2021 – Broken Access Control",
        "cwe": "CWE-639", "mitre": [{"id": "T1078", "name": "Valid Accounts"}],
        "asset": "Other users' account data (horizontal escalation)", "exploitability": 4,
    },
    "Object Reference Style": {
        "category": "access_control", "owasp": "A01:2021 – Broken Access Control",
        "cwe": "CWE-639", "mitre": [{"id": "T1078", "name": "Valid Accounts"}],
        "asset": "Other users' account data (horizontal escalation)", "exploitability": 3,
    },
    "Access Control Response Variety": {
        "category": "access_control", "owasp": "A01:2021 – Broken Access Control",
        "cwe": "CWE-203", "mitre": [{"id": "T1592", "name": "Gather Victim Host Information"}],
        "asset": "Account/user enumeration", "exploitability": 3,
    },
    "MFA Detection": {
        "category": "mfa", "owasp": "A07:2021 – Identification and Authentication Failures",
        "cwe": "CWE-308", "mitre": [{"id": "T1110", "name": "Brute Force"}],
        "asset": "User accounts (single-factor exposure)", "exploitability": 4,
    },
    "MFA Bypass Coverage": {
        "category": "mfa", "owasp": "A07:2021 – Identification and Authentication Failures",
        "cwe": "CWE-287", "mitre": [{"id": "T1556", "name": "Modify Authentication Process"}],
        "asset": "User accounts (MFA bypass)", "exploitability": 3,
    },
    "Backup Code Exposure Surface": {
        "category": "mfa", "owasp": "A07:2021 – Identification and Authentication Failures",
        "cwe": "CWE-522", "mitre": [{"id": "T1556", "name": "Modify Authentication Process"}],
        "asset": "MFA recovery codes", "exploitability": 3,
    },
}

_DEFAULT_THREAT = {
    "category": "general", "owasp": "A05:2021 – Security Misconfiguration",
    "cwe": "CWE-16", "mitre": [{"id": "T1592", "name": "Gather Victim Host Information"}],
    "asset": "General application security posture", "exploitability": 2,
}


def _threat_meta(test_name):
    return THREAT_MAP.get(test_name, _DEFAULT_THREAT)


def enrich_findings(findings):
    """Attach owasp/cwe/mitre/asset/exploitability/priority_score to a copy
    of each finding. Never mutates the original list/dicts."""
    enriched = []
    for f in findings or []:
        f = dict(f)
        meta = _threat_meta(f.get("test", ""))
        sev = f.get("severity", "Info")
        f["owasp"] = meta["owasp"]
        f["cwe"] = meta["cwe"]
        f["mitre"] = meta["mitre"]
        f["asset"] = meta["asset"]
        f["category"] = meta["category"]
        f["exploitability"] = meta["exploitability"] if sev not in ("None", "Info") else 0
        f["priority_score"] = _priority_score(sev, meta["exploitability"])
        enriched.append(f)
    return enriched


def _priority_score(severity, exploitability):
    return SEVERITY_WEIGHT.get(severity, 0) + exploitability * 6


# ---------------------------------------------------------------------------
# 2. Fix prioritization — "what should I fix first?"
# ---------------------------------------------------------------------------
def prioritize_findings(findings, top_n=5):
    """Return actionable findings (severity Critical/High/Medium/Low) ranked
    by priority_score descending, each tagged with its rank and a one-line
    justification. Chain membership adds a bonus (handled by caller via
    `chain_boost` if attack paths are already computed)."""
    enriched = enrich_findings(findings)
    actionable = [f for f in enriched if f.get("severity") in ("Critical", "High", "Medium", "Low")]
    actionable.sort(key=lambda f: f["priority_score"], reverse=True)
    ranked = []
    for i, f in enumerate(actionable, start=1):
        f = dict(f)
        f["rank"] = i
        f["fix_first"] = i <= 3
        f["why"] = _why_first(f)
        ranked.append(f)
    return ranked[:top_n] if top_n else ranked


def _why_first(f):
    sev = f.get("severity")
    expl = f.get("exploitability", 0)
    if sev == "Critical" and expl >= 4:
        return "Critical severity and trivially exploitable — highest business risk."
    if sev == "Critical":
        return "Critical severity — fix before anything else, regardless of complexity."
    if expl >= 4:
        return "Easy for an attacker to exploit even though severity is moderate."
    return f"{sev} severity issue affecting {f.get('asset', 'the application')}."


# ---------------------------------------------------------------------------
# 3. Attack-path chaining — how findings combine into a real attack
# ---------------------------------------------------------------------------
# Each template: id, title, stages (ordered list of categories that must all
# be present with severity != None/Info), narrative per stage, and an overall
# impact statement. The engine only fires a template when every stage has at
# least one matching finding.
CHAIN_TEMPLATES = [
    {
        "id": "session_hijack",
        "title": "Session Hijack → Account Takeover",
        "impact": "An attacker steals a live session and takes over a user's account without ever knowing their password.",
        "stages": [
            {"categories": ["session"], "label": "Steal or predict a session identifier",
             "narrative": "The session/cookie handling weakness lets an attacker capture or guess a valid session token."},
            {"categories": ["transport", "cors"], "label": "Intercept or exfiltrate the token",
             "narrative": "Weak transport security or a permissive CORS policy gives the attacker a channel to read that token in transit."},
            {"categories": ["access_control", "mfa"], "label": "Replay it to reach protected data",
             "narrative": "With no MFA re-check and weak access control, the replayed session is accepted as a fully authenticated user."},
        ],
    },
    {
        "id": "credential_stuffing",
        "title": "Credential Stuffing → Full Account Compromise",
        "impact": "Automated login attempts succeed because nothing slows the attacker down or asks for a second factor.",
        "stages": [
            {"categories": ["rate_limiting"], "label": "Automate unlimited login attempts",
             "narrative": "No rate limiting means an attacker can script thousands of password guesses per minute."},
            {"categories": ["mfa"], "label": "Skip the second factor entirely",
             "narrative": "Missing or bypassable MFA means a correct password alone is enough to log in."},
            {"categories": ["access_control"], "label": "Reach account data directly",
             "narrative": "Once authenticated, weak access control exposes further account/admin functionality."},
        ],
    },
    {
        "id": "idor_walk",
        "title": "Broken Access Control → Mass Data Harvesting",
        "impact": "An attacker with one low-privilege account enumerates and reads every other user's private data.",
        "stages": [
            {"categories": ["recon", "disclosure"], "label": "Learn the ID/URL pattern",
             "narrative": "Information or file disclosure reveals how object IDs, endpoints, or internal paths are structured."},
            {"categories": ["access_control"], "label": "Swap IDs to access other accounts",
             "narrative": "The object-reference weakness lets the attacker substitute another user's ID and get a valid response."},
            {"categories": ["rate_limiting"], "label": "Script it to harvest at scale",
             "narrative": "With no throttling, the attacker automates the ID swap into a full data-scraping loop."},
        ],
    },
    {
        "id": "oauth_token_theft",
        "title": "OAuth Redirect Abuse → Token Theft",
        "impact": "An attacker tricks the OAuth flow into handing a valid access token to a site they control.",
        "stages": [
            {"categories": ["redirect"], "label": "Abuse an unvalidated redirect",
             "narrative": "The open-redirect weakness gives the attacker a trusted-looking URL that actually forwards to their server."},
            {"categories": ["oauth"], "label": "Capture the token via a weak OAuth flow",
             "narrative": "Missing PKCE/state validation or implicit-flow support means the token or auth code is exposed to that redirect."},
            {"categories": ["session"], "label": "Use the stolen token as the victim",
             "narrative": "The attacker replays the stolen token/session to act as the victim in the application."},
        ],
    },
    {
        "id": "recon_to_rce_surface",
        "title": "Information Leak → Infrastructure Compromise",
        "impact": "Small leaks add up to a full map of the backend, including exposed secrets an attacker can use directly.",
        "stages": [
            {"categories": ["recon"], "label": "Fingerprint the stack",
             "narrative": "Verbose errors or disclosed server/version headers tell the attacker exactly what software to target."},
            {"categories": ["disclosure", "traversal"], "label": "Pull exposed files or traverse the filesystem",
             "narrative": "Sensitive file exposure or path traversal hands over config files, credentials, or source code."},
            {"categories": ["access_control"], "label": "Use leaked secrets to log in directly",
             "narrative": "Leaked credentials or internal endpoints let the attacker skip authentication entirely."},
        ],
    },
    {
        "id": "clickjack_phish",
        "title": "UI Redress → Phishing-Driven Fraud",
        "impact": "A victim believes they're using the real site while actually triggering attacker-controlled actions.",
        "stages": [
            {"categories": ["redirect"], "label": "Send a convincing malicious link",
             "narrative": "The open-redirect issue lets a phishing link start on the real domain, defeating link-preview suspicion."},
            {"categories": ["clickjacking"], "label": "Frame the real page invisibly",
             "narrative": "No clickjacking protection lets the attacker overlay the real page inside their own, invisibly."},
            {"categories": ["session"], "label": "Capture the resulting authenticated action",
             "narrative": "Because the victim's real session cookie is used, the attacker-triggered action succeeds as the victim."},
        ],
    },
]


def build_attack_paths(findings):
    """Return a list of fired attack-path chains, each with its stages
    populated with the actual matching findings, an overall severity, and
    a MITRE ATT&CK technique list drawn from the underlying findings."""
    enriched = enrich_findings(findings)
    active = [f for f in enriched if f.get("severity") not in ("None", "Info")]
    by_category = {}
    for f in active:
        by_category.setdefault(f["category"], []).append(f)

    paths = []
    path_id = count(1)
    for tmpl in CHAIN_TEMPLATES:
        stage_matches = []
        fired = True
        for stage in tmpl["stages"]:
            match = None
            for cat in stage["categories"]:
                if by_category.get(cat):
                    # pick the highest-severity finding in this category
                    match = sorted(by_category[cat], key=lambda f: SEVERITY_ORDER.index(f["severity"]))[0]
                    break
            if not match:
                fired = False
                break
            stage_matches.append({
                "label": stage["label"],
                "narrative": stage["narrative"],
                "finding_test": match["test"],
                "finding_result": match["result"],
                "finding_severity": match["severity"],
            })
        if fired:
            worst = min(stage_matches, key=lambda s: SEVERITY_ORDER.index(s["finding_severity"]))
            mitre_ids = []
            for sm in stage_matches:
                meta = _threat_meta(sm["finding_test"])
                for t in meta["mitre"]:
                    if t not in mitre_ids:
                        mitre_ids.append(t)
            paths.append({
                "id": f"chain-{next(path_id)}-{tmpl['id']}",
                "title": tmpl["title"],
                "impact": tmpl["impact"],
                "severity": worst["finding_severity"],
                "stages": stage_matches,
                "mitre": mitre_ids,
            })
    severity_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    paths.sort(key=lambda p: severity_rank.get(p["severity"], 9))
    return paths


# ---------------------------------------------------------------------------
# 4. Safe, descriptive attack simulation
# ---------------------------------------------------------------------------
def simulate_path(path):
    """Turn a built attack path into a numbered, safe-to-read simulation —
    describes attacker behaviour, never generates runnable exploit code."""
    steps = []
    for i, stage in enumerate(path["stages"], start=1):
        steps.append({
            "step": i,
            "title": stage["label"],
            "narrative": stage["narrative"],
            "based_on": f"{stage['finding_test']} — {stage['finding_result']} ({stage['finding_severity']})",
        })
    steps.append({
        "step": len(steps) + 1,
        "title": "Outcome",
        "narrative": path["impact"],
        "based_on": None,
    })
    return {
        "title": path["title"],
        "severity": path["severity"],
        "steps": steps,
        "mitre": path["mitre"],
        "disclaimer": ("This is a descriptive walkthrough of how these findings could be chained together by an "
                       "attacker. AuthGuard does not execute any exploit — use it to brief your team on real impact."),
    }


def simulate_finding(finding):
    """Single-finding fallback simulation when no multi-stage chain fired."""
    meta = _threat_meta(finding.get("test", ""))
    return {
        "title": f"{finding.get('test')} — Isolated Exploitation",
        "severity": finding.get("severity", "Info"),
        "steps": [
            {"step": 1, "title": "Discovery",
             "narrative": f"An attacker probing the target would trigger the same check AuthGuard ran and observe: "
                          f"\"{finding.get('result')}\".", "based_on": finding.get("test")},
            {"step": 2, "title": "Exploitation",
             "narrative": f"Using standard tooling for {meta['category'].replace('_', ' ')} weaknesses, the attacker "
                          f"would target {meta['asset'].lower()}.", "based_on": None},
            {"step": 3, "title": "Outcome",
             "narrative": f"Impact: unauthorized exposure or misuse of {meta['asset'].lower()}.", "based_on": None},
        ],
        "mitre": meta["mitre"],
        "disclaimer": ("This is a descriptive walkthrough, not a live exploit. Use it to explain real-world impact "
                       "to your team."),
    }


# ---------------------------------------------------------------------------
# Business-risk summary used by the AI analyst / report / dashboard
# ---------------------------------------------------------------------------
def business_risk_summary(findings):
    enriched = enrich_findings(findings)
    active = [f for f in enriched if f.get("severity") not in ("None", "Info")]
    assets = {}
    for f in active:
        assets.setdefault(f["asset"], []).append(f["severity"])
    ranked_assets = sorted(
        assets.items(),
        key=lambda kv: min(SEVERITY_ORDER.index(s) for s in kv[1])
    )
    return [{"asset": asset, "count": len(sevs),
              "worst_severity": sorted(sevs, key=SEVERITY_ORDER.index)[0]}
            for asset, sevs in ranked_assets]
