#!/usr/bin/env python3
"""
wp-plugin-security-auditor — static security analysis for WordPress plugins.

Scans a local plugin directory (or .zip) you are authorised to review and
flags the bug classes that actually get WordPress plugins owned:

  * unauthenticated AJAX / admin-post handlers (wp_ajax_nopriv_*, ...)
  * public REST routes (permission_callback __return_true or missing)
  * state-changing handlers with no nonce and/or no capability check
  * unsanitised superglobal input, taint-tracked through assignments
  * $wpdb queries built by string interpolation instead of prepare()
  * unescaped output, unvalidated file uploads
  * option writes reachable without authentication
  * payment / webhook handlers with no signature verification
  * eval / unserialize / include on request data

This is static analysis: a finding is a lead, not a confirmed vulnerability.
Confirm every finding manually in a local lab before reporting it, and only
ever review code you own or are authorised to test.

Usage:
    python3 auditor.py path/to/plugin [--format terminal|json|markdown]
                       [--fail-on critical|high|medium|low|none]
                       [--config config.json] [--output report.md]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import zipfile
from dataclasses import asdict, dataclass, field

__version__ = "1.0.0"

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEVERITY_SCORE = {"critical": 10, "high": 8, "medium": 5, "low": 2}

# --------------------------------------------------------------------------- #
# Rule catalogue: id -> (title, CWE, fix)
# --------------------------------------------------------------------------- #
RULES = {
    "WPSA001": ("Unauthenticated AJAX handler (wp_ajax_nopriv_)",
                "CWE-862",
                "Require authentication (wp_ajax_) unless the action is "
                "genuinely public; add a nonce + capability check inside."),
    "WPSA002": ("Unauthenticated admin-post handler (admin_post_nopriv_)",
                "CWE-862",
                "Require authentication (admin_post_) unless genuinely "
                "public; add a nonce + capability check inside."),
    "WPSA003": ("Public REST route (permission_callback __return_true)",
                "CWE-862",
                "Use a real permission_callback that checks "
                "current_user_can() for the capability the route needs."),
    "WPSA004": ("REST route with no permission_callback",
                "CWE-862",
                "Always declare permission_callback; without it the route "
                "is public and WordPress raises _doing_it_wrong."),
    "WPSA005": ("State-changing handler without a nonce check",
                "CWE-352",
                "Verify a nonce first: check_admin_referer() or "
                "wp_verify_nonce() (check_ajax_referer() for AJAX)."),
    "WPSA006": ("State-changing handler without a capability check",
                "CWE-862",
                "Gate the handler with current_user_can() using the least "
                "privilege that should perform this action."),
    "WPSA007": ("Unsanitised superglobal input",
                "CWE-20",
                "Sanitise on input, e.g. sanitize_text_field( "
                "wp_unslash( $_POST['x'] ) ), absint() for IDs, "
                "sanitize_email() for emails."),
    "WPSA008": ("$wpdb query built by interpolation (SQL injection risk)",
                "CWE-89",
                "Use $wpdb->prepare() with %s/%d placeholders; never "
                "interpolate variables into SQL."),
    "WPSA009": ("Unescaped output of a variable (XSS risk)",
                "CWE-79",
                "Escape on output: esc_html(), esc_attr(), esc_url() or "
                "wp_kses_post() as the context requires."),
    "WPSA010": ("File upload handled without type validation",
                "CWE-434",
                "Validate with wp_check_filetype_and_ext() / "
                "wp_handle_upload() and an explicit mime allow-list; "
                "never trust $_FILES[..]['name'] or ['type']."),
    "WPSA011": ("Option write reachable without authentication",
                "CWE-862",
                "Move update_option()/delete_option() behind authentication "
                "+ capability + nonce, or verify a signed request first."),
    "WPSA012": ("Payment/webhook handler without signature verification",
                "CWE-345",
                "Verify the provider signature (hash_hmac + hash_equals, "
                "or the provider SDK) and the amount/status server-side "
                "before changing any order or granting access."),
    "WPSA013": ("Dangerous sink on request data (eval/unserialize/include)",
                "CWE-94",
                "Never eval/include/unserialize request data. Use "
                "json_decode() and fixed, allow-listed code paths."),
    "WPSA014": ("REST write route gated only by is_user_logged_in",
                "CWE-862",
                "Logged-in is not authorised: check current_user_can() "
                "with the least-privilege capability in "
                "permission_callback, not is_user_logged_in()."),
}

SUPERGLOBALS = ("$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES")
SANITISERS = (
    "sanitize_text_field", "sanitize_textarea_field", "sanitize_email",
    "sanitize_key", "sanitize_title", "sanitize_url", "sanitize_file_name",
    "sanitize_hex_color", "sanitize_option", "absint", "intval", "floatval",
    "doubleval", "boolval", "wp_validate_boolean", "rest_sanitize_boolean",
    "sanitize_user", "sanitize_sql_orderby", "esc_sql",
)
ESCAPERS = (
    "esc_html", "esc_attr", "esc_url", "esc_textarea", "esc_js",
    "wp_kses", "wp_kses_post", "number_format_i18n", "absint", "intval",
)
NONCE_CHECKS = ("check_admin_referer", "check_ajax_referer",
                "wp_verify_nonce", "wp_nonce_field")
MUTATING_CALLS = (
    "update_option", "delete_option", "add_option", "wp_insert_post",
    "wp_update_post", "wp_delete_post", "wp_insert_user", "wp_update_user",
    "delete_user", "wp_delete_user", "update_user_meta", "delete_user_meta",
    "update_post_meta", "delete_post_meta", "add_post_meta",
    "wp_set_current_user", "wp_set_auth_cookie", "update_user_option",
)
SIGNATURE_KEYWORDS = (
    "hash_hmac", "hash_equals", "signature", "verify_signature",
    "webhook_secret", "signing_secret", "stripe-signature",
    "x-hub-signature", "constructevent", "verify_webhook",
    "checksum", "hmac",
)


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    file: str
    line: int
    snippet: str
    reason: str
    fix: str
    cwe: str
    score: int = 0

    def __post_init__(self):
        if not self.score:
            self.score = SEVERITY_SCORE[self.severity]

    def key(self):
        return (self.rule, self.file, self.line, self.snippet.strip())


@dataclass
class PhpFunction:
    name: str
    file: str
    start_line: int
    end_line: int
    body: str
    lines: list = field(default_factory=list)  # (lineno, text)


@dataclass
class Handler:
    hook: str            # e.g. wp_ajax_nopriv_save_thing
    kind: str            # ajax | admin_post | rest
    public: bool         # reachable without authentication
    callback: str        # function/method name, '' for closure/unknown
    file: str
    line: int
    snippet: str


# --------------------------------------------------------------------------- #
# PHP source helpers (regex + brace matching; no PHP runtime required)
# --------------------------------------------------------------------------- #
def _blank_strings_and_comments(src: str) -> str:
    """Replace string/comment contents with spaces, preserving offsets."""
    out = list(src)
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        two = src[i:i + 2]
        if two in ("//", "#") and not (two == "#" and src[i:i + 2] == "#["):
            j = src.find("\n", i)
            j = n if j == -1 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        elif two == "/*":
            j = src.find("*/", i)
            j = n if j == -1 else j + 2
            for k in range(i, min(j, n)):
                if out[k] != "\n":
                    out[k] = " "
            i = j
        elif c in ("'", '"'):
            j = i + 1
            while j < n:
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == c:
                    break
                j += 1
            for k in range(i + 1, min(j, n)):
                if out[k] != "\n":
                    out[k] = " "
            i = j + 1
        else:
            i += 1
    return "".join(out)


def extract_functions(relpath: str, src: str) -> list:
    blanked = _blank_strings_and_comments(src)
    lines = src.splitlines()
    funcs = []
    for m in re.finditer(r"function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", blanked):
        brace = blanked.find("{", m.end())
        semi = blanked.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue  # declaration without body
        depth, i = 0, brace
        while i < len(blanked):
            if blanked[i] == "{":
                depth += 1
            elif blanked[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        start = src.count("\n", 0, m.start()) + 1
        # Unbalanced braces (heredocs, generated code) can run i past EOF;
        # clamp so a malformed file never crashes the scan.
        end = min(src.count("\n", 0, min(i, len(src))) + 1, len(lines))
        funcs.append(PhpFunction(
            name=m.group(1), file=relpath, start_line=start, end_line=end,
            body="\n".join(lines[start - 1:end]),
            lines=[(n, lines[n - 1]) for n in range(start, end + 1)],
        ))
    return funcs


def _callback_name(raw: str) -> str:
    raw = raw.strip()
    m = re.match(r"['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]", raw)
    if m:
        return m.group(1)
    m = re.search(r"['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*\]\s*$", raw)
    if m:  # array( $this, 'method' ) / [ ClassName::class, 'method' ]
        return m.group(1)
    m = re.search(r"::\s*([A-Za-z_][A-Za-z0-9_]*)\s*$", raw)
    if m:
        return m.group(1)
    return ""


def extract_handlers(relpath: str, src: str) -> list:
    handlers = []
    lines = src.splitlines()
    hook_re = re.compile(
        r"add_action\s*\(\s*['\"]"
        r"(wp_ajax_(nopriv_)?[A-Za-z0-9_]+|admin_post_(nopriv_)?[A-Za-z0-9_]+)"
        r"['\"]\s*,\s*([^)]+?(?:\][^)]*)?)\)", re.S)
    for m in hook_re.finditer(src):
        hook = m.group(1)
        line = src.count("\n", 0, m.start()) + 1
        handlers.append(Handler(
            hook=hook,
            kind="ajax" if hook.startswith("wp_ajax") else "admin_post",
            public="_nopriv_" in hook,
            callback=_callback_name(m.group(4)),
            file=relpath, line=line, snippet=lines[line - 1].strip(),
        ))
    return handlers


def _call_blocks(src: str, fname: str):
    """Yield (start_offset, block_text) for each fname( ... ); call."""
    blanked = _blank_strings_and_comments(src)
    for m in re.finditer(r"\b" + re.escape(fname) + r"\s*\(", blanked):
        depth, i = 0, blanked.find("(", m.start())
        start = i
        while i < len(blanked):
            if blanked[i] == "(":
                depth += 1
            elif blanked[i] == ")":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        yield m.start(), src[m.start():i + 1]


def _has_any(text: str, needles) -> bool:
    return any(n in text for n in needles)


def _superglobal_uses(line: str):
    return [sg for sg in SUPERGLOBALS if sg in line]


def _is_sanitised(line: str) -> bool:
    return _has_any(line, SANITISERS)


def _is_presence_check_only(line: str) -> bool:
    """isset()/empty() checks on superglobals are not input usage."""
    stripped = re.sub(r"(isset|empty)\s*\([^)]*\)", "", line)
    return not _superglobal_uses(stripped)


# --------------------------------------------------------------------------- #
# Scanner
# --------------------------------------------------------------------------- #
class Auditor:
    def __init__(self, root: str, config: dict | None = None):
        self.root = root
        self.config = config or {}
        self.ignore_rules = set(self.config.get("ignore_rules", []))
        self.ignore_paths = self.config.get("ignore_paths", [])
        self.findings: list = []
        self.files_scanned = 0
        self.lines_scanned = 0

    # -- plumbing ---------------------------------------------------------- #
    def add(self, rule, severity, file, line, snippet, reason):
        if rule in self.ignore_rules:
            return
        title, cwe, fix = RULES[rule]
        self.findings.append(Finding(
            rule=rule, severity=severity, title=title, file=file, line=line,
            snippet=snippet.strip()[:200], reason=reason, fix=fix, cwe=cwe))

    def php_files(self):
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = [d for d in dirnames
                           if d not in ("vendor", "node_modules", ".git")]
            for name in sorted(filenames):
                if name.endswith(".php"):
                    full = os.path.join(dirpath, name)
                    rel = os.path.relpath(full, self.root)
                    if any(p in rel for p in self.ignore_paths):
                        continue
                    yield rel, full

    def scan(self) -> list:
        sources, functions, handlers = {}, {}, []
        for rel, full in self.php_files():
            try:
                with open(full, encoding="utf-8", errors="replace") as fh:
                    src = fh.read()
            except OSError:
                continue
            self.files_scanned += 1
            self.lines_scanned += src.count("\n") + 1
            sources[rel] = src
            for fn in extract_functions(rel, src):
                functions.setdefault(fn.name, []).append(fn)
            handlers.extend(extract_handlers(rel, src))

        handler_funcs = {}   # function name -> [Handler]
        for h in handlers:
            if h.callback:
                handler_funcs.setdefault(h.callback, []).append(h)

        self._check_handlers(handlers, functions)
        for rel, src in sources.items():
            self._check_rest_routes(rel, src, functions)
            self._check_lines(rel, src, functions, handler_funcs)
        return self._dedupe()

    def _dedupe(self):
        seen, out = set(), []
        for f in sorted(self.findings,
                        key=lambda x: (-SEVERITY_ORDER[x.severity],
                                       x.file, x.line, x.rule)):
            if f.key() in seen:
                continue
            seen.add(f.key())
            out.append(f)
        return out

    # -- handler-level rules ---------------------------------------------- #
    def _check_handlers(self, handlers, functions):
        for h in handlers:
            bodies = functions.get(h.callback, [])
            body = "\n".join(b.body for b in bodies)
            dangerous = _has_any(body, MUTATING_CALLS) or \
                bool(_superglobal_uses(body))
            # A public handler that verifies a provider signature
            # (webhook) is public by design — not a finding.
            verified = bool(body) and _has_any(body.lower(),
                                               SIGNATURE_KEYWORDS)
            if h.public and not verified:
                rule = "WPSA001" if h.kind == "ajax" else "WPSA002"
                self.add(rule, "high" if dangerous else "medium",
                         h.file, h.line, h.snippet,
                         f"Hook '{h.hook}' is reachable by unauthenticated "
                         f"visitors"
                         + (" and its callback reads request data or "
                            "changes state." if dangerous else "."))
                # Option writes inside a public handler: critical lead.
                for b in bodies:
                    for lineno, text in b.lines:
                        if re.search(r"\b(update_option|delete_option|"
                                     r"add_option)\s*\(", text):
                            self.add("WPSA011", "critical", b.file, lineno,
                                     text,
                                     f"Option write inside public handler "
                                     f"'{h.hook}' — anyone can trigger it.")
                self._check_webhook(h, bodies)
            elif not h.public:
                # Authenticated but state-changing: nonce + capability.
                if bodies and _has_any(body, MUTATING_CALLS):
                    if not _has_any(body, NONCE_CHECKS):
                        self.add("WPSA005", "medium", h.file, h.line,
                                 h.snippet,
                                 f"Handler '{h.hook}' changes state with no "
                                 f"nonce verification (CSRF).")
                    if "current_user_can" not in body:
                        self.add("WPSA006", "high", h.file, h.line,
                                 h.snippet,
                                 f"Handler '{h.hook}' changes state with no "
                                 f"current_user_can() check — any logged-in "
                                 f"user may reach it.")

    def _check_webhook(self, h, bodies):
        name = (h.hook + " " + h.callback).lower()
        if not re.search(r"webhook|payment|ipn|callback|gateway|checkout",
                         name):
            return
        body = "\n".join(b.body for b in bodies).lower()
        if body and not _has_any(body, SIGNATURE_KEYWORDS):
            self.add("WPSA012", "critical", h.file, h.line, h.snippet,
                     f"Public payment/webhook handler '{h.hook}' shows no "
                     f"signature verification (no hash_hmac/hash_equals/"
                     f"secret check) before acting on the request.")

    # -- REST routes -------------------------------------------------------- #
    def _check_rest_routes(self, rel, src, functions):
        lines = src.splitlines()
        for offset, block in _call_blocks(src, "register_rest_route"):
            line = src.count("\n", 0, offset) + 1
            snippet = lines[line - 1].strip()
            methods = re.search(r"['\"]methods['\"]\s*=>\s*([^,\]]+)", block)
            write = bool(methods and re.search(
                r"POST|PUT|PATCH|DELETE|CREATABLE|EDITABLE|DELETABLE",
                methods.group(1), re.I))
            if "__return_true" in block:
                self.add("WPSA003", "high" if write else "medium",
                         rel, line, snippet,
                         "REST route is public (__return_true)"
                         + (" and accepts write methods." if write else "."))
            elif "permission_callback" not in block:
                self.add("WPSA004", "high" if write else "medium",
                         rel, line, snippet,
                         "REST route declares no permission_callback, so "
                         "it is reachable without authentication.")
            elif write and "is_user_logged_in" in block \
                    and "current_user_can" not in block:
                cbm = re.search(r"['\"]callback['\"]\s*=>\s*([^,\]]+)",
                                block)
                cbody = ""
                if cbm:
                    cbody = "\n".join(
                        b.body for b in functions.get(
                            _callback_name(cbm.group(1)), []))
                if "current_user_can" not in cbody and (
                        not cbody or _has_any(cbody, MUTATING_CALLS)):
                    self.add("WPSA014", "high", rel, line, snippet,
                             "REST write route only checks "
                             "is_user_logged_in — any logged-in user "
                             "(e.g. subscriber) can change state; no "
                             "current_user_can() capability check.")
            cb = re.search(r"['\"]callback['\"]\s*=>\s*([^,\]]+)", block)
            if cb and ("__return_true" in block
                       or "permission_callback" not in block):
                name = _callback_name(cb.group(1))
                fake = Handler(hook="rest_route", kind="rest", public=True,
                               callback=name, file=rel, line=line,
                               snippet=snippet)
                bodies = functions.get(name, [])
                for b in bodies:
                    for lineno, text in b.lines:
                        if re.search(r"\b(update_option|delete_option|"
                                     r"add_option)\s*\(", text):
                            self.add("WPSA011", "critical", b.file, lineno,
                                     text,
                                     "Option write inside a public REST "
                                     "route callback.")
                if re.search(r"webhook|payment|ipn|callback",
                             name.lower()):
                    self._check_webhook(fake, bodies)

    # -- line-level rules with taint tracking ------------------------------ #
    def _check_lines(self, rel, src, functions, handler_funcs):
        lines = src.splitlines()
        # Map line -> enclosing function (for context).
        enclosing = {}
        for fns in functions.values():
            for fn in fns:
                if fn.file == rel:
                    for n in range(fn.start_line, fn.end_line + 1):
                        enclosing[n] = fn
        tainted = {}  # var name -> line where taint entered
        for idx, raw in enumerate(lines, start=1):
            line = raw.strip()
            if not line or line.startswith(("//", "*", "/*", "#")):
                continue
            if "wpsa:ignore" in line:
                continue
            fn = enclosing.get(idx)
            public_ctx = bool(fn and any(
                h.public for h in handler_funcs.get(fn.name, [])))

            # Taint source: $x = $_POST['y'] (unsanitised)
            assign = re.match(r"(\$[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+);?$",
                              line)
            if assign and _superglobal_uses(assign.group(2)) \
                    and not _is_sanitised(assign.group(2)) \
                    and not _is_presence_check_only(line):
                tainted[assign.group(1)] = idx
                self.add("WPSA007",
                         "high" if public_ctx else "medium",
                         rel, idx, raw,
                         f"{assign.group(1)} is assigned raw request data "
                         f"with no sanitisation.")
            elif assign and _is_sanitised(assign.group(2)):
                tainted.pop(assign.group(1), None)

            # Direct superglobal use outside assignment/presence checks.
            if _superglobal_uses(line) and not assign \
                    and not _is_presence_check_only(line) \
                    and not _is_sanitised(line) \
                    and not re.search(r"\b(echo|print)\b", line) \
                    and "$wpdb" not in line \
                    and not re.search(r"\b(eval|unserialize|include|"
                                      r"require)\b", line) \
                    and not _has_any(line + (lines[idx - 2] if idx >= 2 else ""),
                                     ("wp_handle_upload",
                                            "wp_handle_sideload",
                                            "wp_check_filetype")):
                self.add("WPSA007",
                         "high" if public_ctx else "medium",
                         rel, idx, raw,
                         "Request data used directly with no sanitisation.")

            # $wpdb interpolation
            if re.search(r"\$wpdb\s*->\s*(query|get_results|get_row|"
                         r"get_var|get_col)\s*\(", line) \
                    and "prepare" not in line:
                interpolated = bool(re.search(
                    r'"[^"]*\$[A-Za-z_{]', line)) or \
                    bool(re.search(r"\.\s*\$[A-Za-z_]", line)) or \
                    bool(_superglobal_uses(line)) or \
                    any(v in line for v in tainted)
                if interpolated:
                    self.add("WPSA008", "critical", rel, idx, raw,
                             "SQL built by interpolating variables instead "
                             "of $wpdb->prepare() placeholders.")

            # Unescaped echo
            echo = re.search(r"\b(echo|print)\s+(.+);?$", line) or \
                re.search(r"<\?=\s*(.+?)\?>", line)
            if echo:
                expr = echo.group(echo.lastindex)
                var = re.search(r"(\$[A-Za-z_][A-Za-z0-9_]*)", expr)
                if var and not _has_any(expr, ESCAPERS):
                    sev = "high" if (_superglobal_uses(expr)
                                     or var.group(1) in tainted) \
                        else "medium"
                    self.add("WPSA009", sev, rel, idx, raw,
                             f"{var.group(1)} is output with no escaping "
                             f"(esc_html/esc_attr/esc_url).")

            # File upload
            if "move_uploaded_file" in line:
                body = fn.body if fn else src
                if not _has_any(body, ("wp_check_filetype",
                                       "wp_handle_upload",
                                       "wp_handle_sideload",
                                       "mime_content_type",
                                       "wp_allowed_mime_types")):
                    self.add("WPSA010", "high", rel, idx, raw,
                             "move_uploaded_file() with no file-type "
                             "validation in the enclosing function.")
            if re.search(r"\$_FILES\[[^\]]+\]\s*\[\s*['\"](name|type)['\"]",
                         line) and not _is_sanitised(line):
                self.add("WPSA010", "medium", rel, idx, raw,
                         "Client-supplied $_FILES name/type trusted "
                         "directly; both are attacker-controlled.")

            # Dangerous sinks
            sink = re.search(r"\b(eval|unserialize)\s*\(([^)]*)\)", line) or \
                re.search(r"\b(include|require)(_once)?\s*\(?\s*(\$[^\s;)]+)",
                          line)
            if sink:
                arg = sink.group(sink.lastindex)
                if _superglobal_uses(arg) or \
                        any(v in arg for v in tainted):
                    self.add("WPSA013", "critical", rel, idx, raw,
                             f"{sink.group(1)}() on request data.")

            # Webhook-ish function handling POST with no verification,
            # even if registration was not found.
            if fn and fn.name not in handler_funcs and idx == fn.start_line and re.search(
                    r"webhook|ipn", fn.name, re.I):
                body = fn.body.lower()
                if _superglobal_uses(fn.body) and \
                        not _has_any(body, SIGNATURE_KEYWORDS):
                    self.add("WPSA012", "high", rel, idx, raw,
                             f"Function {fn.name}() processes webhook "
                             f"input with no signature verification.")


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #
def summary(findings):
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] += 1
    return counts


def report_terminal(findings, files, lines):
    counts = summary(findings)
    out = [f"wp-plugin-security-auditor v{__version__}",
           f"Scanned {files} PHP file(s), {lines} lines.",
           f"Findings: {len(findings)} "
           f"(critical {counts['critical']}, high {counts['high']}, "
           f"medium {counts['medium']}, low {counts['low']})", ""]
    for f in findings:
        out += [f"[{f.severity.upper()}] {f.rule} {f.title} ({f.cwe})",
                f"  {f.file}:{f.line}  {f.snippet}",
                f"  Why: {f.reason}",
                f"  Fix: {f.fix}", ""]
    if not findings:
        out.append("No findings. Static analysis only — still review "
                   "manually before shipping.")
    return "\n".join(out)


def report_json(findings, files, lines):
    return json.dumps({
        "tool": "wp-plugin-security-auditor", "version": __version__,
        "files_scanned": files, "lines_scanned": lines,
        "summary": summary(findings),
        "findings": [asdict(f) for f in findings],
    }, indent=2)


def report_markdown(findings, files, lines):
    counts = summary(findings)
    out = ["# WordPress Plugin Security Audit", "",
           f"Scanned **{files}** PHP file(s), **{lines}** lines. "
           f"**{len(findings)}** finding(s): "
           + ", ".join(f"{s} {counts[s]}" for s in
                       ("critical", "high", "medium", "low")), "",
           "> Static analysis only. Confirm each finding manually in a "
           "local lab before reporting.", ""]
    for f in findings:
        out += [f"## [{f.severity.upper()}] {f.rule} — {f.title}",
                f"- **Location:** `{f.file}:{f.line}` ({f.cwe}, "
                f"score {f.score}/10)",
                f"- **Evidence:** `{f.snippet}`",
                f"- **Why:** {f.reason}",
                f"- **Fix:** {f.fix}", ""]
    return "\n".join(out)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def resolve_target(path: str):
    """Return (root_dir, cleanup_dir_or_None). Handles .zip safely."""
    if os.path.isdir(path):
        return path, None
    if os.path.isfile(path) and path.endswith(".zip"):
        tmp = tempfile.mkdtemp(prefix="wpsa-")
        with zipfile.ZipFile(path) as zf:
            for member in zf.namelist():
                dest = os.path.realpath(os.path.join(tmp, member))
                if not dest.startswith(os.path.realpath(tmp) + os.sep):
                    raise ValueError(f"Unsafe path in zip: {member}")
            zf.extractall(tmp)
        return tmp, tmp
    raise ValueError(f"Not a directory or .zip: {path}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Static security auditor for WordPress plugins "
                    "(authorised local review only).")
    ap.add_argument("target", help="plugin directory or .zip file")
    ap.add_argument("--format", choices=("terminal", "json", "markdown"),
                    default="terminal")
    ap.add_argument("--output", help="write report to this file")
    ap.add_argument("--config", help="JSON config: ignore_rules, "
                                     "ignore_paths")
    ap.add_argument("--fail-on", default="high",
                    choices=("critical", "high", "medium", "low", "none"),
                    help="exit 1 if any finding is at/above this severity "
                         "(default: high; use in CI)")
    ap.add_argument("--version", action="version",
                    version=f"%(prog)s {__version__}")
    args = ap.parse_args(argv)

    config = {}
    if args.config:
        try:
            with open(args.config, encoding="utf-8") as fh:
                config = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: cannot read config: {exc}", file=sys.stderr)
            return 2
    try:
        root, cleanup = resolve_target(args.target)
    except (ValueError, zipfile.BadZipFile) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    auditor = Auditor(root, config)
    findings = auditor.scan()
    render = {"terminal": report_terminal, "json": report_json,
              "markdown": report_markdown}[args.format]
    text = render(findings, auditor.files_scanned, auditor.lines_scanned)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"Report written to {args.output} "
              f"({len(findings)} finding(s))")
    else:
        print(text)
    if cleanup:
        import shutil
        shutil.rmtree(cleanup, ignore_errors=True)
    if args.fail_on == "none":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] >= threshold
                    for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
