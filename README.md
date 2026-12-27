<div align="center">

# 🛡️ wp-plugin-security-auditor 🦋

### Static security analysis for WordPress plugins — 14 rules, severity, CWE, file:line proof and a fix for every lead.

![Python](https://img.shields.io/badge/Python-3-3776AB?style=flat-square&logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-e63b7a?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-18_tests_passing-2dd4ee?style=flat-square)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero-7a3be6?style=flat-square)

**By [Himanshu Kumari](https://itsbutterflygirl.github.io)** · Ethical Hacker · [GitHub](https://github.com/itsbutterflygirl) · [Credits & Reviews](https://itsbutterflygirl.github.io/credits.html)

</div>

---

**Static security analysis for WordPress plugins** — one Python file, zero
dependencies, built for the way plugin vulnerabilities actually happen.

Point it at a plugin directory (or `.zip`) you are authorised to review. It
maps every AJAX / admin-post / REST entry point, follows request data through
assignments, and reports each lead with **severity, CWE, file:line evidence,
the exact code, why it matters, and the fix**.

> ⚠️ **Authorised use only.** Review code you own, code in your local lab, or
> code inside a programme whose written scope covers it. A finding is a lead,
> not a confirmed vulnerability — confirm manually in a local lab before
> reporting anything to a vendor.

## Demo

Against the deliberately vulnerable fixture in `tests/fixtures/`:

```console
$ python3 auditor.py tests/fixtures/vulnerable-plugin
wp-plugin-security-auditor v1.0.0
Scanned 1 PHP file(s), 75 lines.
Findings: 23 (critical 6, high 10, medium 7, low 0)

[CRITICAL] WPSA011 Option write reachable without authentication (CWE-862)
  vulnerable-plugin.php:11  update_option( 'vuln_setting', $value );
  Why: Option write inside public handler 'wp_ajax_nopriv_save_setting' — anyone can trigger it.
  Fix: Move update_option()/delete_option() behind authentication + capability + nonce, or verify a signed request first.

[CRITICAL] WPSA008 $wpdb query built by interpolation (SQL injection risk) (CWE-89)
  vulnerable-plugin.php:20  $results = $wpdb->get_results( "SELECT * FROM wp_items WHERE id = $id" );
  Why: SQL built by interpolating variables instead of $wpdb->prepare() placeholders.
  Fix: Use $wpdb->prepare() with %s/%d placeholders; never interpolate variables into SQL.
  ...
```

The same features written the secure way
(`tests/fixtures/safe-plugin`) produce **0 findings** — nonce + capability
checks, sanitised input, `$wpdb->prepare()`, escaped output, a real REST
`permission_callback`, and a signature-verified webhook are all recognised.

## Install

No dependencies. Python 3.10+.

```bash
git clone https://github.com/itsbutterflygirl/wp-plugin-security-auditor
cd wp-plugin-security-auditor
python3 auditor.py /path/to/plugin
```

## Usage

```bash
python3 auditor.py plugin-dir                     # terminal report
python3 auditor.py plugin.zip                     # zip works too
python3 auditor.py plugin-dir --format json       # machine-readable
python3 auditor.py plugin-dir --format markdown --output report.md
python3 auditor.py plugin-dir --fail-on medium    # CI gate
python3 auditor.py plugin-dir --config examples/config.json
```

**Exit codes (CI-ready):** `0` = nothing at/above `--fail-on`
(default `high`), `1` = findings at/above threshold, `2` = usage error.

**Config** (`--config`, see `examples/config.json`): `ignore_rules`,
`ignore_paths`. Inline suppression after manual review:
`// wpsa:ignore reviewed — reason`.

## Rules

| ID | Detects | Severity logic |
|----|---------|----------------|
| WPSA001 | `wp_ajax_nopriv_` unauthenticated AJAX handler | High if callback reads input / changes state |
| WPSA002 | `admin_post_nopriv_` unauthenticated handler | High if callback reads input / changes state |
| WPSA003 | REST route with `permission_callback => __return_true` | High for write methods |
| WPSA004 | REST route with **no** `permission_callback` | High for write methods |
| WPSA005 | State-changing handler, no nonce check (CSRF) | Medium |
| WPSA006 | State-changing handler, no `current_user_can()` | High |
| WPSA007 | Unsanitised `$_GET/$_POST/$_REQUEST/$_COOKIE/$_FILES` (taint-tracked) | High in public handlers |
| WPSA008 | `$wpdb` query built by interpolation, no `prepare()` | Critical |
| WPSA009 | Unescaped `echo` of a variable | High if tainted |
| WPSA010 | `move_uploaded_file()` / trusted `$_FILES` name-type, no validation | High / Medium |
| WPSA011 | `update_option`/`delete_option` inside a public handler or REST route | Critical |
| WPSA012 | Payment/webhook handler, no signature verification | Critical |
| WPSA013 | `eval`/`unserialize`/`include` on request data | Critical |
| WPSA014 | REST write route gated only by `is_user_logged_in`, no capability check | High |

Smart enough to stay quiet on the secure pattern: a public webhook that
verifies `hash_hmac` + `hash_equals` is **not** flagged — public-by-design is
only a bug when nothing authenticates the request.

## How it works

1. Walks the plugin (skipping `vendor/`, `node_modules/`), reads every PHP file.
2. Extracts functions with brace matching (string/comment aware) and maps
   `add_action` hooks + `register_rest_route` calls to their callbacks.
3. Applies handler-level rules with full callback context (nonce? capability?
   signature? option writes?).
4. Applies line-level rules with taint tracking: `$x = $_POST['y']` taints
   `$x`, so a later `echo $x` or interpolated query is scored as attacker
   controlled; sanitising the assignment clears the taint.
5. Dedupes, sorts by severity, renders terminal / JSON / Markdown.

## Honest limits

- **Static analysis, not proof.** Regex + brace matching, not a full PHP AST.
  Dynamic hook names, closures with complex bodies, and cross-file data flow
  can hide or invent leads. Every finding needs manual confirmation.
- Taint tracking is intra-file and assignment-based; it will miss flows
  through function returns, arrays and object properties.
- Severity is a triage score, not a CVSS rating. Real impact depends on
  prerequisites (settings, roles, gateway configuration) — check them.
- It does not test live sites and never sends requests anywhere.

## Tests

18 tests: every rule fires on the vulnerable fixture, zero false positives on
the safe fixture, JSON/Markdown reports, exit codes, zip scanning, config
ignores, inline suppression.

```bash
python3 -m unittest discover -s tests -v   # or: python3 -m pytest tests/ -q
```

## Author

**Himanshu Kumari** — ethical hacker / cybersecurity researcher / aspiring
red teamer. Portfolio: https://itsbutterflygirl.github.io ·
GitHub: https://github.com/itsbutterflygirl

MIT License.

---

<div align="center">

Built by [**Himanshu Kumari 🦋**](https://itsbutterflygirl.github.io) — ethical hacker & cybersecurity researcher.
Authorized testing only · Proof, not promises.

[🌐 Portfolio](https://itsbutterflygirl.github.io) · [🏆 Credits & Reviews](https://itsbutterflygirl.github.io/credits.html) · [⭐ Work With Me](https://github.com/itsbutterflygirl/itsbutterflygirl/issues/1)

</div>
