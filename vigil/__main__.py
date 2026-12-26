"""Command line: python -m vigil [demo | serve | analyse FILES | samples | eval]"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import report
from .config import Settings
from .pipeline import Vigil
from .simulate import Sim


def serve(settings: Settings, vigil: Vigil) -> None:
    import uvicorn

    from .api import create_app
    print(f"\n  Dashboard:    http://{settings.host}:{settings.port}")
    if settings.generated_token:
        print(f"  Access token: {settings.generated_token}\n  (new on every start; set VIGIL_ANALYSTS in .env to keep one)")
    print(f"  Model:        {vigil.llm.model if vigil.llm else 'none, using the fixed playbook'}\n  Containment:  {settings.connector}\n")
    if settings.host not in ("127.0.0.1", "localhost", "::1"):
        print("  Warning: this is reachable from other computers. Put it behind HTTPS.\n")
    uvicorn.run(create_app(settings, vigil), host=settings.host, port=settings.port, log_level="warning")


def main() -> int:
    p = argparse.ArgumentParser(prog="vigil", description="An AI SOC analyst that asks before it acts.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo", help="load the sample logs, investigate them, and open the dashboard")
    sub.add_parser("serve", help="open the dashboard with the data already stored")
    a = sub.add_parser("analyse", aliases=["analyze"], help="investigate log files and write reports")
    a.add_argument("files", nargs="+", type=Path)
    a.add_argument("--out", type=Path, default=Path("reports"))
    s = sub.add_parser("samples", help="write the sample log files")
    s.add_argument("--out", type=Path, default=Path("samples"))
    e = sub.add_parser("eval", help="measure accuracy on labelled synthetic logs")
    e.add_argument("--seeds", type=int, default=10)
    args = p.parse_args()

    if args.cmd == "samples":
        args.out.mkdir(parents=True, exist_ok=True)
        for name, data in Sim().files().items():
            (args.out / name).write_bytes(data)
            print("wrote", args.out / name)
        return 0
    if args.cmd == "eval":
        from .evaluate import evaluate
        print(json.dumps(evaluate(args.seeds), indent=2))
        return 0
    settings = Settings.from_env()
    if args.cmd in ("analyse", "analyze"):
        settings.db_path = ":memory:"
    vigil = Vigil(settings)
    if args.cmd in ("analyse", "analyze"):
        files = [g for f in args.files for g in (sorted(f.parent.glob(f.name)) if "*" in f.name else [f])]  # Windows does not expand *
        for f in files:
            r = vigil.ingest(f.name, f.read_bytes())
            print(f"{f.name}: {r['parsed']:,} events" + (f", {r['skipped']} lines skipped" if r["skipped"] else ""))
        args.out.mkdir(parents=True, exist_ok=True)
        for inc in vigil.analyse():
            inv = inc["investigation"]
            (args.out / f"{inc['id']}.md").write_text(report.markdown(inc, vigil.store), encoding="utf-8")
            (args.out / f"{inc['id']}.html").write_text(report.html_page(inc, vigil.store), encoding="utf-8")
            print(f"{inc['id']}  {inc['severity']:<8}  {inv['verdict']:<10} {inv['confidence']:>3}%  {inc['title']}")
        print(f"Reports are in {args.out}/")
        return 0
    if args.cmd == "demo" and not vigil.store.files():
        print("Loading the sample logs...")
        for name, data in Sim().files().items():
            vigil.ingest(name, data)
        vigil.analyse()
    serve(settings, vigil)
    return 0


if __name__ == "__main__":
    sys.exit(main())
