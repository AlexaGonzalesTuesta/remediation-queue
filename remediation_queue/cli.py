"""Command line: python -m remediation_queue <command>"""
from __future__ import annotations

import argparse
from pathlib import Path

from remediation_queue.config import ROOT, load_policy, load_services

DEFAULT_OUT = ROOT / "docs/data/queue.json"


def cmd_scan(args) -> int:
    from remediation_queue.scan import run_all
    run_all()
    return 0


def cmd_build(args) -> int:
    from remediation_queue.build import write_queue
    q = write_queue(Path(args.out))
    counts = {}
    for f in q["findings"]:
        counts[f["priority"]] = counts.get(f["priority"], 0) + 1
    tiers = "  ".join(f"{k}: {counts.get(k, 0)}" for k in ["P1", "P2", "P3", "P4"])
    print(f"Wrote {len(q['findings'])} findings to {Path(args.out)}")
    print(tiers)
    return 0


def cmd_show(args) -> int:
    from remediation_queue.build import build_queue
    q = build_queue()
    print(f"{'#':>2}  {'Pri':3}  {'Score':>5}  {'Service':15}  Finding")
    for i, f in enumerate(q["findings"][: args.top], 1):
        kev = "  [KEV]" if f.get("kev") else ""
        print(f"{i:>2}  {f['priority']:3}  {f['score']:>5}  {f['service']:15}  {f['title']}{kev}")
    return 0


def cmd_gate(args) -> int:
    from remediation_queue.build import build_queue
    from remediation_queue.gate import evaluate
    q = build_queue()
    result = evaluate(q["findings"], load_services(), load_policy(), day_offset=args.days)
    names = [args.service] if args.service else list(result)
    blocked = False
    for name in names:
        if name not in result:
            print(f"Unknown service: {name}. Choose from: {', '.join(result)}")
            return 2
        r = result[name]
        print(f"{name:15}  {r['decision']}")
        for reason in r["reasons"]:
            print(f"{'':17}- {reason}")
        blocked = blocked or r["decision"] == "BLOCK"
    if args.report:
        return 0
    return 1 if blocked else 0


def cmd_serve(args) -> int:
    import functools
    import http.server
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(ROOT / "docs"))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), handler)
    print(f"Dashboard running at http://localhost:{args.port}/  (press Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.")
    finally:
        server.server_close()
    return 0


def cmd_eval(args) -> int:
    from remediation_queue.evaluate import run
    run(write=not args.no_write)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="remediation_queue",
                                description="Rank security findings by business risk and gate releases.")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("scan", help="run Bandit, detect-secrets and pip-audit on targets/")

    b = sub.add_parser("build", help="score findings and write the dashboard data file")
    b.add_argument("--out", default=str(DEFAULT_OUT))

    s = sub.add_parser("show", help="print the top of the queue")
    s.add_argument("--top", type=int, default=10)

    g = sub.add_parser("gate", help="pass or block a release; exit code 1 when blocked")
    g.add_argument("--service", help="check one service (default: all)")
    g.add_argument("--days", type=int, default=0, help="simulate days passing (SLA clock)")
    g.add_argument("--report", action="store_true", help="print the decision but always exit 0")

    e = sub.add_parser("eval", help="run the evaluation suite and write eval/RESULTS.md")
    e.add_argument("--no-write", action="store_true")

    v = sub.add_parser("serve", help="open the dashboard locally")
    v.add_argument("--port", type=int, default=8000)

    args = p.parse_args(argv)
    handlers = {"scan": cmd_scan, "build": cmd_build, "show": cmd_show,
                "gate": cmd_gate, "eval": cmd_eval, "serve": cmd_serve}
    return handlers[args.command](args)
