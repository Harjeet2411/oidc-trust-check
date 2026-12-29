import argparse, json, os
from . import __version__
from .check import check_text, InputError, SEV, worst


def main(argv=None):
    ap = argparse.ArgumentParser(prog="oidc-trust-check",
        description="Audit IAM role trust policies for GitHub Actions OIDC mistakes.")
    ap.add_argument("paths", nargs="+", help="JSON files or directories (trust policy, get-role or list-roles output)")
    ap.add_argument("--fail-on", choices=["medium", "high"], default="high")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    ap.add_argument("--version", action="version", version=__version__)
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return 64 if e.code else 0
    files = []
    for p in a.paths:
        if os.path.isdir(p):
            for root, _, names in sorted(os.walk(p)):
                files += [os.path.join(root, n) for n in sorted(names) if n.endswith(".json")]
        else:
            files.append(p)
    res, errs = {}, {}
    for p in files:
        try:
            with open(p, encoding="utf-8") as fh:
                res[p] = check_text(fh.read())
        except (OSError, InputError) as e:
            errs[p] = str(e)
    limit = SEV[a.fail_on]
    bad = bool(errs) or any(worst(v) >= limit for v in res.values())
    if a.format == "json":
        print(json.dumps({"results": {p: [f.__dict__ for f in v] for p, v in res.items()}, "errors": errs}, indent=2))
    else:
        n = 0
        for p, v in res.items():
            for f in v:
                n += 1
                print(f"{p}  [{f.severity.upper():6}] {f.rule}  role={f.role}")
                print(f"    {f.message}")
                print(f"    fix: {f.fix}")
        for p, e in errs.items():
            print(f"{p}  ERROR {e}")
        print(f"\n{len(res)} file(s), {n} finding(s), {len(errs)} error(s)")
    return 2 if bad else 0
