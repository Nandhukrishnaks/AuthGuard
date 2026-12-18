"""
AuthGuard AI Advisor — Google Gemini integration for security remediation.

Usage:
    from ai_advisor import get_remediation
    result = get_remediation(test, result_str, severity, detail)

Returns a dict:
    {
        "available": True,
        "explanation": str,
        "impact": str,
        "steps": [str, ...],
        "priority": str,
        "reference": str
    }
    or if unavailable:
    {
        "available": False,
        "message": str
    }

Also provides:
    get_role_explanation(test, result, severity, detail, role) -> dict
        Tailored explanation for "developer" | "manager" | "executive".
        Always returns usable content: falls back to a deterministic,
        template-based explanation (built from intelligence.py's threat
        map) when GEMINI_API_KEY is unset, then upgrades to AI prose when
        the key is present.

    get_remediation_code(test, result, severity, detail, language) -> dict
        Concrete code-level fix for a finding in a chosen language/
        framework. Falls back to a curated snippet library for common
        categories (headers, cookies, CORS, rate limiting, access
        control, JWT, redirects, clickjacking) when no API key is set.

Requires GEMINI_API_KEY environment variable to be set for full AI mode.
Uses the google-genai SDK (google-genai package) with gemini-2.5-flash.
"""

import os
import json
from dotenv import load_dotenv

import intelligence

load_dotenv()

GEMINI_API_KEY = os.environ.get("AQ.Ab8RN6LlioZf94s4i7-yU3-0ry0DA14wlzSwEsNNXHz1BnKcfw", "")

_PROMPT_TEMPLATE = """You are a senior cybersecurity expert helping non-technical users understand and fix security vulnerabilities found during a web security scan.

Security finding:
- Test: {test}
- Result: {result}
- Severity: {severity}
- Technical Detail: {detail}

Provide a remediation report as JSON with EXACTLY these fields:
- "explanation": Clear, plain-English explanation of what this vulnerability means and why it matters (2-3 sentences, suitable for someone with no security background).
- "impact": What an attacker could concretely do if they exploit this (1-2 sentences, be specific and real-world).
- "steps": Array of 3-5 specific, actionable remediation steps. Each step must be a complete sentence a developer can act on immediately.
- "priority": Exactly one of: "Immediate action required" | "Fix within 24 hours" | "Fix within this week" | "Fix when convenient"
- "reference": The most relevant security standard or document (e.g., "OWASP Top 10 A02:2021", "RFC 6797 HSTS", "CWE-614").

Return ONLY valid JSON. No markdown formatting. No text outside the JSON object."""


def _call_gemini(prompt: str) -> str:
    """Call the Gemini API using the new google-genai SDK and return the text response."""
    from google import genai  # type: ignore
    client = genai.Client(api_key=GEMINI_API_KEY)
    response = client.models.generate_content(
        model="gemini-3.5-flash",
        contents=prompt,
    )
    return response.text.strip()


def _strip_fences(text: str) -> str:
    """Strip markdown code fences the model occasionally adds."""
    if text.startswith("```"):
        lines = text.split("\n")
        inner = [l for l in lines if not l.strip().startswith("```")]
        text = "\n".join(inner)
    return text.strip()


def get_remediation(test: str, result_str: str, severity: str, detail: str) -> dict:
    """
    Generate AI-powered remediation advice for a security finding using Google Gemini.

    Args:
        test:       The scanner test name (e.g. "SSL/TLS", "Cookie Security")
        result_str: The result string from the scanner
        severity:   Severity level ("Critical" | "High" | "Medium" | "Low" | "None" | "Info")
        detail:     Technical detail string from the scanner

    Returns:
        dict with 'available' key and either remediation data or an error message.
    """
    # Non-issues don't need AI analysis
    if severity in ("None", "Info"):
        return {
            "available": True,
            "explanation": "This check passed successfully — no issues were detected for this test.",
            "impact": "No risk identified from this specific check.",
            "steps": ["No action required. Continue monitoring regularly and re-scan periodically."],
            "priority": "No action needed",
            "reference": "N/A"
        }

    if not GEMINI_API_KEY:
        return {
            "available": False,
            "message": (
                "AI remediation is not configured. "
                "Set the GEMINI_API_KEY environment variable to enable AI-powered fix suggestions. "
                "Get a free API key at https://aistudio.google.com/"
            )
        }

    try:
        prompt = _PROMPT_TEMPLATE.format(
            test=test,
            result=result_str,
            severity=severity,
            detail=detail
        )
        text = _call_gemini(prompt)
        text = _strip_fences(text)
        data = json.loads(text)
        data["available"] = True
        return data

    except ImportError:
        return {
            "available": False,
            "message": "AI library not installed. Run: pip install google-genai"
        }
    except json.JSONDecodeError:
        return {
            "available": False,
            "message": "AI returned an unexpected response. Please try again in a moment."
        }
    except Exception as e:
        err = str(e)
        if any(k in err.upper() for k in ("API_KEY", "CREDENTIAL", "PERMISSION", "UNAUTHENTICATED", "INVALID_ARGUMENT", "API KEY")):
            return {
                "available": False,
                "message": "Invalid or missing Gemini API key. Please check your GEMINI_API_KEY environment variable."
            }
        return {
            "available": False,
            "message": f"AI analysis is temporarily unavailable. Please try again shortly. ({err[:120]})"
        }


# ═══════════════════════════════════════════════════════════════════════════
# AI Security Analyst — role-tailored explanations
# ═══════════════════════════════════════════════════════════════════════════
ROLE_META = {
    "developer": {"label": "Developer", "icon": "👩‍💻"},
    "manager":   {"label": "Engineering Manager", "icon": "🧭"},
    "executive": {"label": "Executive / CISO", "icon": "📊"},
}

_ROLE_PROMPTS = {
    "developer": (
        "Explain this finding to a software developer who will fix it today. Be technical and specific: "
        "name the exact code-level cause and what to change. 2-4 sentences, no fluff."
    ),
    "manager": (
        "Explain this finding to an engineering manager planning sprint work. Cover: what it is, how much "
        "effort it likely takes to fix, and how to prioritize it against other work. 2-4 sentences."
    ),
    "executive": (
        "Explain this finding to a non-technical executive/CISO who cares about business risk, compliance, "
        "and cost of inaction. Avoid jargon. 2-4 sentences focused on business impact and urgency."
    ),
}


def _fallback_role_explanation(test, result, severity, detail, role):
    """Deterministic, always-available explanation built from intelligence.py's
    threat-intelligence map. Used when Gemini isn't configured, or as the
    baseline the AI prose is asked to build on."""
    meta = intelligence._threat_meta(test)
    asset = meta["asset"]
    owasp = meta["owasp"]
    cwe = meta["cwe"]
    mitre = ", ".join(f"{m['id']} ({m['name']})" for m in meta["mitre"])

    if role == "developer":
        text = (f"'{test}' flagged as {result.lower()}. This maps to {owasp} / {cwe}. "
                f"Technically, this means the check that should protect {asset.lower()} is not enforced — "
                f"look at how {test.lower()} is implemented in the request/response path and compare it "
                f"against the OWASP guidance for {owasp.split('–')[0].strip()}.")
    elif role == "manager":
        text = (f"'{test}' is a {severity.lower()}-severity gap affecting {asset.lower()}. It maps to "
                f"{owasp}, a well-documented category, so the fix is generally well-scoped — plan it "
                f"based on severity: {('this sprint' if severity in ('Critical', 'High') else 'the next planning cycle')}.")
    else:  # executive
        text = (f"A {severity.lower()}-severity weakness was found that puts {asset.lower()} at risk. "
                f"In attacker terms this aligns with MITRE technique {mitre or 'reconnaissance/exploitation'}. "
                f"{'This should be treated as an urgent, board-visible risk.' if severity == 'Critical' else 'It should be tracked and remediated on a defined timeline.'}")

    return {
        "available": True,
        "role": role,
        "explanation": text,
        "owasp": owasp,
        "cwe": cwe,
        "mitre": meta["mitre"],
        "asset": asset,
        "source": "AuthGuard Risk Intelligence (offline)",
    }


def get_role_explanation(test: str, result_str: str, severity: str, detail: str, role: str) -> dict:
    """Return a role-tailored explanation of a finding. Always returns
    usable content — deterministic fallback if Gemini isn't configured."""
    role = role if role in ROLE_META else "developer"

    if severity in ("None", "Info"):
        return {
            "available": True, "role": role,
            "explanation": "This check passed — nothing to explain, no risk to report for this item.",
            "owasp": None, "cwe": None, "mitre": [], "asset": None,
            "source": "AuthGuard Risk Intelligence (offline)",
        }

    baseline = _fallback_role_explanation(test, result_str, severity, detail, role)

    if not GEMINI_API_KEY:
        return baseline

    try:
        prompt = (
            f"You are a senior application security consultant.\n"
            f"Finding: {test} — {result_str} (severity: {severity}). Technical detail: {detail}\n"
            f"Relevant context: {baseline['owasp']}, {baseline['cwe']}, asset at risk: {baseline['asset']}.\n\n"
            f"{_ROLE_PROMPTS[role]}\n\n"
            f"Return ONLY plain text (no markdown, no JSON) — just the explanation."
        )
        text = _call_gemini(prompt)
        text = text.strip().strip("`")
        if text:
            baseline["explanation"] = text
            baseline["source"] = "Gemini AI"
        return baseline
    except Exception:
        # Any AI failure silently falls back to the deterministic baseline —
        # the feature must never go blank.
        return baseline


# ═══════════════════════════════════════════════════════════════════════════
# AI-generated remediation code, multiple languages/frameworks
# ═══════════════════════════════════════════════════════════════════════════
LANGUAGE_META = {
    "python_flask": {"label": "Python (Flask)"},
    "node_express": {"label": "Node.js (Express)"},
    "django":       {"label": "Python (Django)"},
    "php":          {"label": "PHP"},
    "java_spring":  {"label": "Java (Spring)"},
}

# Curated, always-available snippets keyed by intelligence.py `category`.
# Kept intentionally short and copy-pasteable — a real starting point, not
# a full solution.
CODE_TEMPLATES = {
    "transport": {
        "python_flask": "from flask_talisman import Talisman\nTalisman(app, force_https=True, strict_transport_security=True)",
        "node_express": "const helmet = require('helmet');\napp.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true }));\n// Also redirect http -> https at the load balancer / reverse proxy.",
        "django": "# settings.py\nSECURE_SSL_REDIRECT = True\nSECURE_HSTS_SECONDS = 31536000\nSECURE_HSTS_INCLUDE_SUBDOMAINS = True",
        "php": "<?php\nif (empty($_SERVER['HTTPS'])) {\n    header('Location: https://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI']);\n    exit;\n}\nheader('Strict-Transport-Security: max-age=31536000; includeSubDomains');",
        "java_spring": "// SecurityConfig.java\nhttp.requiresChannel(channel -> channel.anyRequest().requiresSecure())\n    .headers(headers -> headers.httpStrictTransportSecurity(hsts -> hsts.includeSubDomains(true).maxAgeInSeconds(31536000)));",
    },
    "session": {
        "python_flask": "app.config.update(\n    SESSION_COOKIE_SECURE=True,\n    SESSION_COOKIE_HTTPONLY=True,\n    SESSION_COOKIE_SAMESITE='Lax',\n)",
        "node_express": "app.use(session({\n  cookie: { secure: true, httpOnly: true, sameSite: 'lax' },\n  resave: false, saveUninitialized: false,\n}));",
        "django": "# settings.py\nSESSION_COOKIE_SECURE = True\nSESSION_COOKIE_HTTPONLY = True\nSESSION_COOKIE_SAMESITE = 'Lax'",
        "php": "session_set_cookie_params([\n    'secure' => true,\n    'httponly' => true,\n    'samesite' => 'Lax',\n]);\nsession_start();",
        "java_spring": "// application.properties\nserver.servlet.session.cookie.secure=true\nserver.servlet.session.cookie.http-only=true\nserver.servlet.session.cookie.same-site=lax",
    },
    "cors": {
        "python_flask": "from flask_cors import CORS\nCORS(app, origins=['https://your-trusted-frontend.com'], supports_credentials=True)\n# Never combine origins='*' with supports_credentials=True.",
        "node_express": "const cors = require('cors');\napp.use(cors({\n  origin: ['https://your-trusted-frontend.com'],\n  credentials: true,\n}));",
        "django": "# settings.py (django-cors-headers)\nCORS_ALLOWED_ORIGINS = ['https://your-trusted-frontend.com']\nCORS_ALLOW_CREDENTIALS = True",
        "php": "$allowed = ['https://your-trusted-frontend.com'];\n$origin = $_SERVER['HTTP_ORIGIN'] ?? '';\nif (in_array($origin, $allowed, true)) {\n    header(\"Access-Control-Allow-Origin: $origin\");\n    header('Access-Control-Allow-Credentials: true');\n}",
        "java_spring": "@Bean\nCorsConfigurationSource corsConfigurationSource() {\n    CorsConfiguration cfg = new CorsConfiguration();\n    cfg.setAllowedOrigins(List.of(\"https://your-trusted-frontend.com\"));\n    cfg.setAllowCredentials(true);\n    UrlBasedCorsConfigurationSource src = new UrlBasedCorsConfigurationSource();\n    src.registerCorsConfiguration(\"/**\", cfg);\n    return src;\n}",
    },
    "rate_limiting": {
        "python_flask": "from flask_limiter import Limiter\nfrom flask_limiter.util import get_remote_address\nlimiter = Limiter(get_remote_address, app=app, default_limits=['5 per minute'])\n\n@app.route('/login', methods=['POST'])\n@limiter.limit('5 per minute')\ndef login(): ...",
        "node_express": "const rateLimit = require('express-rate-limit');\nconst loginLimiter = rateLimit({ windowMs: 60_000, max: 5 });\napp.post('/login', loginLimiter, loginHandler);",
        "django": "# views.py (django-ratelimit)\nfrom django_ratelimit.decorators import ratelimit\n\n@ratelimit(key='ip', rate='5/m', block=True)\ndef login(request): ...",
        "php": "// Simple token-bucket via Redis/APCu, or use a framework middleware.\n// Example concept: reject if attempts_in_last_60s($ip) > 5\nif (login_attempts($ip, 60) > 5) {\n    http_response_code(429);\n    exit('Too many attempts, try again later.');\n}",
        "java_spring": "// Bucket4j example\nBucket bucket = Bucket.builder()\n    .addLimit(Bandwidth.classic(5, Refill.greedy(5, Duration.ofMinutes(1))))\n    .build();\nif (!bucket.tryConsume(1)) {\n    return ResponseEntity.status(429).body(\"Too many requests\");\n}",
    },
    "access_control": {
        "python_flask": "@app.route('/api/orders/<int:order_id>')\n@login_required\ndef get_order(order_id):\n    order = Order.query.get_or_404(order_id)\n    if order.user_id != current_user.id:\n        abort(403)  # <-- the ownership check that was missing\n    return jsonify(order.to_dict())",
        "node_express": "app.get('/api/orders/:id', requireAuth, async (req, res) => {\n  const order = await Order.findById(req.params.id);\n  if (!order || order.userId !== req.user.id) return res.status(403).end();\n  res.json(order);\n});",
        "django": "@login_required\ndef order_detail(request, order_id):\n    order = get_object_or_404(Order, pk=order_id)\n    if order.user_id != request.user.id:\n        raise PermissionDenied  # 403\n    return JsonResponse(order.to_dict())",
        "php": "$order = get_order($orderId);\nif (!$order || $order['user_id'] !== $_SESSION['user_id']) {\n    http_response_code(403);\n    exit('Forbidden');\n}",
        "java_spring": "@GetMapping(\"/api/orders/{id}\")\npublic ResponseEntity<?> getOrder(@PathVariable Long id, @AuthenticationPrincipal User user) {\n    Order order = orderRepo.findById(id).orElseThrow();\n    if (!order.getUserId().equals(user.getId())) {\n        return ResponseEntity.status(403).build();\n    }\n    return ResponseEntity.ok(order);\n}",
    },
    "jwt": {
        "python_flask": "import jwt\ntry:\n    payload = jwt.decode(token, SECRET, algorithms=['HS256'])  # pin the algorithm!\nexcept jwt.InvalidTokenError:\n    abort(401)\n# Never accept alg='none' and never trust an alg the client supplies.",
        "node_express": "const jwt = require('jsonwebtoken');\ntry {\n  const payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });\n} catch (e) {\n  return res.status(401).end();\n}",
        "django": "import jwt\ntry:\n    payload = jwt.decode(token, settings.JWT_SECRET, algorithms=['HS256'])\nexcept jwt.InvalidTokenError:\n    return JsonResponse({'error': 'unauthorized'}, status=401)",
        "php": "use Firebase\\JWT\\JWT;\ntry {\n    $decoded = JWT::decode($token, new Key($secret, 'HS256')); // pin algorithm\n} catch (Exception $e) {\n    http_response_code(401);\n    exit;\n}",
        "java_spring": "Jwts.parserBuilder()\n    .setSigningKey(key)\n    .requireIssuer(\"your-app\")\n    .build()\n    .parseClaimsJws(token); // throws on invalid/none-alg tokens",
    },
    "redirect": {
        "python_flask": "ALLOWED_REDIRECTS = {'/dashboard', '/settings'}\ntarget = request.args.get('next', '/dashboard')\nif target not in ALLOWED_REDIRECTS:\n    target = '/dashboard'\nreturn redirect(target)",
        "node_express": "const ALLOWED = new Set(['/dashboard', '/settings']);\nconst target = ALLOWED.has(req.query.next) ? req.query.next : '/dashboard';\nres.redirect(target);",
        "django": "ALLOWED_REDIRECTS = {'/dashboard', '/settings'}\ntarget = request.GET.get('next', '/dashboard')\nif target not in ALLOWED_REDIRECTS:\n    target = '/dashboard'\nreturn redirect(target)",
        "php": "$allowed = ['/dashboard', '/settings'];\n$target = in_array($_GET['next'] ?? '', $allowed, true) ? $_GET['next'] : '/dashboard';\nheader(\"Location: $target\");",
        "java_spring": "Set<String> allowed = Set.of(\"/dashboard\", \"/settings\");\nString target = allowed.contains(next) ? next : \"/dashboard\";\nreturn \"redirect:\" + target;",
    },
    "clickjacking": {
        "python_flask": "@app.after_request\ndef set_frame_options(resp):\n    resp.headers['X-Frame-Options'] = 'DENY'\n    resp.headers['Content-Security-Policy'] = \"frame-ancestors 'none'\"\n    return resp",
        "node_express": "const helmet = require('helmet');\napp.use(helmet.frameguard({ action: 'deny' }));\napp.use(helmet.contentSecurityPolicy({ directives: { frameAncestors: [\"'none'\"] } }));",
        "django": "# settings.py\nX_FRAME_OPTIONS = 'DENY'\n# Add CSP middleware with frame-ancestors 'none' for defense in depth.",
        "php": "header('X-Frame-Options: DENY');\nheader(\"Content-Security-Policy: frame-ancestors 'none'\");",
        "java_spring": "http.headers(headers -> headers.frameOptions(frame -> frame.deny()));",
    },
}


def get_remediation_code(test: str, result_str: str, severity: str, detail: str, language: str) -> dict:
    """Return a code-level fix for a finding in the requested language.
    Uses a curated snippet library first (always available, zero cost);
    asks Gemini to adapt/expand it when an API key is configured."""
    language = language if language in LANGUAGE_META else "python_flask"
    meta = intelligence._threat_meta(test)
    category = meta["category"]
    template = CODE_TEMPLATES.get(category, {}).get(language)

    result = {
        "available": True,
        "language": LANGUAGE_META[language]["label"],
        "category": category,
        "code": template,
        "note": None,
        "source": "AuthGuard curated snippet library",
    }

    if template is None:
        result["note"] = (f"No curated snippet exists yet for '{test}' in {LANGUAGE_META[language]['label']}. "
                           f"Set GEMINI_API_KEY for AI-generated code, or fix this manually following the "
                           f"remediation steps above (OWASP: {meta['owasp']}).")
        if not GEMINI_API_KEY:
            result["available"] = False
            return result

    if not GEMINI_API_KEY:
        return result

    try:
        prompt = (
            f"You are a senior secure-coding assistant. A web security scan found:\n"
            f"Test: {test}\nResult: {result_str}\nSeverity: {severity}\nDetail: {detail}\n\n"
            f"Write a short, correct, copy-pasteable remediation code snippet in {LANGUAGE_META[language]['label']} "
            f"that fixes this specific issue. Include a 1-line comment explaining the key change. "
            f"Return ONLY the code (with comments), no markdown fences, no prose before/after."
        )
        code = _call_gemini(prompt)
        # Strip fences if model returned them anyway
        if code.startswith("```"):
            lines = [l for l in code.split("\n") if not l.strip().startswith("```")]
            code = "\n".join(lines)
        code = code.strip()
        if code:
            result["code"] = code
            result["available"] = True
            result["note"] = None
            result["source"] = "Gemini AI"
        return result
    except Exception:
        return result
