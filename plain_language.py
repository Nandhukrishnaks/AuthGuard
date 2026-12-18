"""
plain_language.py

Presentation-only helper layer for AuthGuard.

This module NEVER changes what gets scanned, how risk is scored, or what
data is stored — it only decorates the existing findings/headers dicts
with extra, purely-cosmetic fields (friendly_*) so templates can show
plain-English explanations to non-technical users, while every original
field (test, result, severity, detail, value, desc, ...) stays exactly
as the scanner and database produced it.
"""

# ---------------------------------------------------------------------------
# What each severity means, in plain words.
# ---------------------------------------------------------------------------
SEVERITY_META = {
    "Critical": {"label": "Fix Right Away", "icon": "🔴",
                 "plain": "A serious problem — an attacker could exploit this today."},
    "High":     {"label": "Fix Soon", "icon": "🟠",
                 "plain": "A significant issue. Aim to fix this within a day or two."},
    "Medium":   {"label": "Should Fix", "icon": "🟡",
                 "plain": "Worth fixing in your next update."},
    "Low":      {"label": "Minor", "icon": "🔵",
                 "plain": "A small improvement — not urgent."},
    "None":     {"label": "Passed", "icon": "✅",
                 "plain": "No problem found here — this is working correctly."},
    "Info":     {"label": "Note", "icon": "ℹ️",
                 "plain": "Informational only — this check didn't fully run, or no action is needed."},
}

def severity_meta(severity):
    return SEVERITY_META.get(severity, {"label": severity or "Unknown", "icon": "⚪", "plain": ""})


# ---------------------------------------------------------------------------
# What each test category actually checks, in plain words.
# ---------------------------------------------------------------------------
TEST_META = {
    "SSL/TLS": {
        "icon": "🔒", "title": "Website Encryption",
        "plain": "Checks whether the connection between visitors and your site is encrypted and trustworthy."},
    "Cookie Security": {
        "icon": "🍪", "title": "Login Session Safety",
        "plain": "Checks whether the small files that keep users logged in are locked down against theft."},
    "HTTP Method Bypass": {
        "icon": "🚪", "title": "Blocked Actions",
        "plain": "Checks whether someone could change or delete data using requests that should be refused."},
    "Path Traversal": {
        "icon": "📁", "title": "Private File Protection",
        "plain": "Checks whether an attacker could trick the server into revealing files it shouldn't."},
    "Information Disclosure": {
        "icon": "🗒️", "title": "Information Leakage",
        "plain": "Checks whether the site accidentally reveals technical details that could help an attacker."},
    "CORS Misconfiguration": {
        "icon": "🔗", "title": "Cross-Site Data Sharing",
        "plain": "Checks whether other websites can read data from yours that they shouldn't be able to."},
    "Open Redirect": {
        "icon": "↪️", "title": "Redirect Safety",
        "plain": "Checks whether your site could be used to send visitors to a scam or phishing page."},
    "Clickjacking": {
        "icon": "🖱️", "title": "Clickjacking Protection",
        "plain": "Checks whether your page can be secretly hidden inside another site to trick clicks."},
    "Sensitive File Exposure": {
        "icon": "🗃️", "title": "Hidden File Exposure",
        "plain": "Checks whether private files, like passwords or configs, are sitting somewhere public."},
    "Rate Limiting": {
        "icon": "⏳", "title": "Abuse Protection",
        "plain": "Checks whether the site can slow down someone hammering it with automated requests."},
    "Direct Access Control": {
        "icon": "🔑", "title": "Login Enforcement",
        "plain": "Checks whether private-looking pages can be opened directly without logging in."},
}

_DEFAULT_TEST_META = {"icon": "🧪", "title": None, "plain": "A security check performed on your website."}

def test_meta(test_name):
    meta = TEST_META.get(test_name, dict(_DEFAULT_TEST_META))
    if meta.get("title") is None:
        meta = dict(meta)
        meta["title"] = test_name
    return meta


def annotate_findings(findings):
    """Return a new list of finding dicts with extra friendly_* keys added.
    Original keys (test, result, severity, detail) are left untouched."""
    annotated = []
    for f in findings or []:
        f = dict(f)  # never mutate the original
        tmeta = test_meta(f.get("test", ""))
        smeta = severity_meta(f.get("severity", "Info"))
        f["friendly_icon"] = tmeta["icon"]
        f["friendly_title"] = tmeta["title"]
        f["friendly_check"] = tmeta["plain"]
        f["severity_label"] = smeta["label"]
        f["severity_icon"] = smeta["icon"]
        f["severity_plain"] = smeta["plain"]
        annotated.append(f)
    return annotated


# ---------------------------------------------------------------------------
# Security headers, in plain words.
# ---------------------------------------------------------------------------
HEADER_FRIENDLY = {
    "Strict-Transport-Security":  {"name": "Force Secure Connections", "plain": "Makes sure visitors always connect over encrypted HTTPS, never plain HTTP."},
    "Content-Security-Policy":    {"name": "Script Source Control", "plain": "Limits which sources are allowed to run scripts or load content on your pages."},
    "X-Frame-Options":             {"name": "Clickjacking Guard", "plain": "Stops other sites from secretly embedding your page inside their own."},
    "X-Content-Type-Options":      {"name": "File-Type Guessing Block", "plain": "Stops the browser from misreading a file as something it isn't."},
    "Referrer-Policy":             {"name": "Referrer Privacy", "plain": "Controls how much of your visitors' browsing path is shared with other sites."},
    "Permissions-Policy":          {"name": "Device Permissions Lock", "plain": "Restricts which sites features (camera, mic, location) are allowed to be used."},
    "Cross-Origin-Opener-Policy":  {"name": "Window Isolation", "plain": "Keeps your page isolated from other windows/tabs that could try to snoop on it."},
    "Cross-Origin-Resource-Policy":{"name": "Resource Sharing Lock", "plain": "Stops other websites from pulling in your images, scripts, or files directly."},
    "X-XSS-Protection":            {"name": "Legacy Script Filter", "plain": "An older browser feature that tries to block obvious injected-script attacks."},
}

def header_friendly(header_name):
    return HEADER_FRIENDLY.get(header_name, {"name": header_name, "plain": "A security setting sent by the server."})


def annotate_headers(headers_analysis):
    """Return a new headers_analysis dict with friendly names/descriptions
    added to each present/missing entry. Original 'value'/'desc' untouched."""
    if not headers_analysis:
        return headers_analysis
    out = dict(headers_analysis)
    present = {}
    for name, meta in (headers_analysis.get("present") or {}).items():
        meta = dict(meta)
        friendly = header_friendly(name)
        meta["friendly_name"] = friendly["name"]
        meta["friendly_plain"] = friendly["plain"]
        present[name] = meta
    missing = {}
    for name, meta in (headers_analysis.get("missing") or {}).items():
        meta = dict(meta)
        friendly = header_friendly(name)
        meta["friendly_name"] = friendly["name"]
        meta["friendly_plain"] = friendly["plain"]
        missing[name] = meta
    out["present"] = present
    out["missing"] = missing
    return out
