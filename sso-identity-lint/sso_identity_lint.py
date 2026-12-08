#!/usr/bin/env python3
"""sso-identity-lint: find PHP SSO logins that select an account by a
request-supplied username and skip the local password.

The rule is a three-part composition:
  1. the file talks to an external identity provider (wp-json, OAuth, userinfo,
     Hybridauth, Basic auth);
  2. it calls login(true) / login(1), the "caller already authenticated" path;
  3. it creates or looks up an account with a username-shaped value, and
  4. there is no binding marker (externalOptions / getBoundUserId / socialLogin).

Point it at a login-plugin directory, not the whole application: a binding
marker anywhere in the scanned tree suppresses the hit.
"""
import argparse
import json
import re
import sys
from pathlib import Path

RULES = {
    "external_auth": re.compile(
        r"wp-json/wp/v2/users/me|/userinfo|oauth2?/(?:authorize|token)|access_token|hybridauth|"
        r"Authorization:\s*Basic",
        re.I,
    ),
    "no_pass_login": re.compile(r"->login\s*\(\s*(?:true|1)\b|->login\s*\(\s*\$noPass", re.I),
    "username_lookup": re.compile(
        r"createUserIfNotExists\s*\(|new\s+User\s*\(\s*0\s*,|userExists\s*\(", re.I
    ),
    "request_source": re.compile(r"\$_(?:POST|GET|REQUEST)\s*\[\s*['\"]([^'\"]+)['\"]\s*\]"),
    "binding": re.compile(
        r"getExternalOption|externalOptions|getBoundUserId|getBindingValue|socialLogin",
        re.I,
    ),
}


def scan_file(path):
    text = path.read_text(encoding="utf-8", errors="replace")
    hits = {}
    for name, rx in RULES.items():
        for lineno, line in enumerate(text.splitlines(), 1):
            m = rx.search(line)
            if m:
                hits[name] = (lineno, m.group(0), line.strip()[:180])
                break
    return hits


def main():
    ap = argparse.ArgumentParser(
        description="Find username-as-identity SSO logins in PHP source."
    )
    ap.add_argument("path", help="PHP file or plugin directory to scan")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args()

    root = Path(args.path)
    if not root.exists():
        print(f"not found: {root}", file=sys.stderr)
        return 2
    files = [root] if root.is_file() else sorted(root.rglob("*.php"))

    matches = {}
    for f in files:
        for name, hit in scan_file(f).items():
            matches.setdefault(name, []).append((str(f), hit[0], hit[1], hit[2]))

    has_chain = all(k in matches for k in ("external_auth", "no_pass_login", "username_lookup"))
    bound = "binding" in matches
    hit = bool(has_chain and not bound)

    result = {
        "target": str(root),
        "files_scanned": len(files),
        "hit": hit,
        "binding_present": bound,
        "matches": {
            k: [{"file": f, "line": ln, "token": tok, "snippet": sn} for f, ln, tok, sn in v]
            for k, v in matches.items()
        },
    }

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    elif hit:
        print(f"[HIT] {root}")
        for key in ("external_auth", "no_pass_login", "username_lookup", "request_source"):
            for f, ln, tok, sn in matches.get(key, [])[:1]:
                print(f"  {key}: {f}:{ln}: {sn}")
        print("  reason: external auth success + username-based account selection + login() without a local password; no binding marker")
    elif bound and has_chain:
        f, ln, tok, sn = matches["binding"][0]
        print(f"[OK] {root}: binding marker present at {f}:{ln}")
    else:
        print(f"[OK] {root}: pattern incomplete")
        for key in ("external_auth", "no_pass_login", "username_lookup", "binding"):
            if key in matches:
                f, ln, tok, sn = matches[key][0]
                print(f"  {key}: {f}:{ln}")
            else:
                print(f"  {key}: missing")
    return 1 if hit else 0


if __name__ == "__main__":
    sys.exit(main())
