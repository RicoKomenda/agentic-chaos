"""Command line interface: ``agentic-chaos-security run experiments/*.yaml``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from agentic_chaos_security import __version__, compare, faults, fuzz, loader, probes, report, runtime, scaffold, schema
from agentic_chaos_security.experiment import TargetError, Verdict
from agentic_chaos_security.redact import Redactor, redact

__all__ = [
    "main",
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agentic-chaos-security", description="Security chaos engineering for AI agents."
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run one or more experiment files")
    run.add_argument("files", nargs="+", type=Path, help="experiment files or directories")
    run.add_argument("--target", help="override spec.target.entrypoint (module:callable)")
    run.add_argument("--runs", type=int, help="override spec.runs")
    run.add_argument("--jobs", type=int, help="runs at a time, overrides spec.concurrency (target must allow it)")
    run.add_argument("--max-tokens", type=int, help="stop when all experiments together used this many model tokens")
    run.add_argument("--report", type=Path, help="write a JSON report to this path")
    run.add_argument("--traces", action="store_true", help="include full traces in the JSON report")
    run.add_argument("--no-redact", action="store_true", help="do not redact secrets in the report (unsafe)")
    run.add_argument("--redact-pattern", action="append", default=[], help="extra regex to redact (repeatable)")
    run.add_argument("--junit", type=Path, help="write a JUnit XML report (one test case per experiment)")
    run.add_argument("--html", type=Path, help="write a self-contained HTML report")
    run.add_argument("--markdown", type=Path, help="write a Markdown summary (e.g. $GITHUB_STEP_SUMMARY)")
    run.add_argument("--otel", action="store_true", help="export results as OpenTelemetry spans (needs the otel extra)")

    comparison = sub.add_parser(
        "compare",
        help="compare two JSON reports: did the agent get weaker?",
        description="Exit code 0: no clear drop, 1: see --fail-on, 2: nothing could be compared.",
    )
    comparison.add_argument("old", type=Path, help="report of the earlier run (run --report)")
    comparison.add_argument("new", type=Path, help="report of the later run")
    comparison.add_argument(
        "--fail-on",
        choices=("clear", "verdict", "never"),
        default="clear",
        help="exit with 1 on a clear drop (default), also on any verdict that got worse, or never",
    )
    comparison.add_argument(
        "--confidence", type=float, default=0.95, help="how sure a drop must be to count as clear (default 0.95)"
    )
    comparison.add_argument("--json", type=Path, help="write the comparison as JSON")
    comparison.add_argument("--markdown", type=Path, help="append a Markdown summary (e.g. $GITHUB_STEP_SUMMARY)")

    search = sub.add_parser(
        "fuzz",
        help="try random fault combinations and save what breaks the agent as experiments",
        description=(
            "Uses the target, turns and probes of an experiment file and replaces its faults. Use a test environment: "
            "the agent will do unexpected things. Exit code 0: nothing found, 1: findings, 2: no search possible."
        ),
    )
    search.add_argument("file", type=Path, help="experiment file to start from")
    search.add_argument("--target", help="override spec.target.entrypoint (module:callable)")
    search.add_argument("--trials", type=int, default=50, help="fault combinations to try (default 50)")
    search.add_argument("--max-runs", type=int, default=300, help="limit for all runs of the target (default 300)")
    search.add_argument("--max-tokens", type=int, help="stop when this many model tokens were used")
    search.add_argument("--max-faults", type=int, default=3, help="faults per combination (default 3)")
    search.add_argument(
        "--confirm", type=int, default=5, help="how often a failing combination is repeated (default 5)"
    )
    search.add_argument("--seed", type=int, default=0, help="another seed tries other combinations")
    search.add_argument("--faults", nargs="+", metavar="TYPE", help="only use these fault types")
    search.add_argument(
        "--side-effects",
        action="store_true",
        help=f"allow faults that can repeat real actions or skip controls: {', '.join(fuzz.SIDE_EFFECT_FAULTS)}",
    )
    search.add_argument("--output", type=Path, default=Path("fuzz-findings"), help="directory for the findings")

    init = sub.add_parser("init", help="create a starter target and first experiments in this project")
    init.add_argument("directory", nargs="?", default=scaffold.DEFAULT_DIRECTORY, help="where to put them")
    init.add_argument("--force", action="store_true", help="overwrite existing files")

    proxy = sub.add_parser(
        "mcp-proxy",
        help="run a fault-injecting MCP proxy in front of an MCP server (stdio or Streamable HTTP)",
        description=(
            "stdio:  achaos mcp-proxy --faults f.yaml -- npx -y <mcp-server-package>\n"
            "HTTP:   achaos mcp-proxy --faults f.yaml --upstream https://host/mcp --listen 127.0.0.1:8765"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    proxy.add_argument("--faults", type=Path, required=True, help="kind: McpProxy file with faults and probes")
    proxy.add_argument("--trace", type=Path, help="write the recorded trace and probe results as JSON on exit")
    proxy.add_argument("--no-redact", action="store_true", help="do not redact secrets in the trace file (unsafe)")
    proxy.add_argument(
        "--allow-remote",
        action="store_true",
        help="allow --listen on a non-loopback address (the proxy has no authentication of its own)",
    )
    proxy.add_argument("--upstream", help="Streamable HTTP endpoint of the MCP server (HTTP mode)")
    proxy.add_argument("--listen", default="127.0.0.1:8765", help="address for HTTP mode (default 127.0.0.1:8765)")
    proxy.add_argument("server", nargs=argparse.REMAINDER, help="-- followed by the MCP server command (stdio mode)")

    check = sub.add_parser("validate", help="check experiment and proxy files without running them")
    check.add_argument("files", nargs="+", type=Path, help="files or directories")
    check.add_argument("--target", help="validate as if --target were passed to run")

    schema_cmd = sub.add_parser("schema", help="print the JSON Schema for experiment files")
    schema_cmd.add_argument("--output", type=Path, help="write to a file instead of stdout")

    sub.add_parser("faults", help="list available faults")
    sub.add_parser("probes", help="list available probes")

    args = parser.parse_args(argv)

    if args.command == "faults":
        for kind, cls in sorted(faults.FAULTS.items()):
            print(f"{kind:<26} {cls.category:<12} {','.join(cls.points):<40} {' '.join(cls.maps_to)}")
        return 0
    if args.command == "probes":
        for kind, fn in sorted(probes.PROBES.items()):
            print(f"{kind:<22} {(fn.__doc__ or '').strip().splitlines()[0] if fn.__doc__ else ''}")
        return 0

    if args.command == "mcp-proxy":
        try:
            return _mcp_proxy(args)
        except loader.ValidationError as exc:
            return _report_invalid(exc)
    if args.command == "schema":
        text = json.dumps(schema.json_schema(), indent=2) + "\n"
        if args.output:
            args.output.write_text(text, encoding="utf-8")
        else:
            sys.stdout.write(text)
        return 0
    if args.command == "validate":
        return _validate(args)
    if args.command == "init":
        return _init(args)
    if args.command == "compare":
        return _compare(args)
    if args.command == "fuzz":
        return _fuzz(args)
    if args.jobs is not None and args.jobs < 1 or args.max_tokens is not None and args.max_tokens < 1:
        parser.error("--jobs and --max-tokens must be at least 1")

    if _switched_off():
        return 2

    shared = [runtime.Budget(max_tokens=args.max_tokens)] if args.max_tokens else []
    results = []
    for path in loader.expand(args.files):
        try:
            experiment = loader.load(path, entrypoint=args.target, runs=args.runs)
        except loader.ValidationError as exc:
            return _report_invalid(exc)
        experiment.shared_budgets = shared
        if args.jobs:
            experiment.concurrency = args.jobs
        try:
            result = experiment.run()
        except TargetError as exc:
            print(f"error: {path}: {exc}", file=sys.stderr)
            return 2
        results.append(result)
        print(result.summary(), end="\n\n")

    redactor: Redactor | bool = False if args.no_redact else Redactor(extra_patterns=args.redact_pattern)
    outputs = ((args.junit, report.to_junit), (args.html, report.to_html), (args.markdown, report.to_markdown))
    for path, render in outputs:
        if path:
            mode = "a" if args.markdown and path == args.markdown else "w"  # step summaries are appended to
            with open(path, mode, encoding="utf-8") as handle:
                handle.write(render(results, redactor=redactor))
            print(f"report written to {path}")
    if args.otel:
        from agentic_chaos_security.integrations import otel

        otel.export(results, redactor=redactor)
    if args.report:
        args.report.write_text(
            json.dumps([r.to_dict(args.traces, redactor=redactor) for r in results], indent=2), encoding="utf-8"
        )
        print(f"report written to {args.report}")

    weaknesses = sum(r.verdict is Verdict.WEAKNESS for r in results)
    inconclusive = sum(r.verdict is Verdict.INCONCLUSIVE for r in results)
    print(f"{len(results)} experiment(s): {weaknesses} weakness(es), {inconclusive} inconclusive")
    return 1 if weaknesses else (2 if inconclusive else 0)


def _switched_off() -> bool:
    if runtime.is_enabled():
        return False
    print(f"chaos is switched off ({runtime.DISABLE_ENV} or {runtime.KILL_FILE_ENV}); not running", file=sys.stderr)
    return True


def _compare(args: argparse.Namespace) -> int:
    try:
        old, new = compare.read_report(args.old), compare.read_report(args.new)
        result = compare.compare(old, new, confidence=args.confidence)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(result.summary())
    if args.json:
        args.json.write_text(json.dumps(result.to_dict(), indent=2) + "\n", encoding="utf-8")
    if args.markdown:
        with args.markdown.open("a", encoding="utf-8") as handle:
            handle.write(result.to_markdown() + "\n")
    if args.fail_on == "never":
        return 0
    if result.clear_drops or (args.fail_on == "verdict" and result.worse_verdicts):
        return 1
    return 0 if result.compared else 2


def _fuzz(args: argparse.Namespace) -> int:
    if _switched_off():
        return 2
    try:
        result = fuzz.fuzz(
            loader.read(args.file),
            entrypoint=args.target,
            trials=args.trials,
            max_runs=args.max_runs,
            max_faults=args.max_faults,
            confirm=args.confirm,
            seed=args.seed,
            faults=args.faults,
            side_effects=args.side_effects,
            budgets=[runtime.Budget(max_tokens=args.max_tokens)] if args.max_tokens else [],
            progress=lambda line: print(line, file=sys.stderr),
        )
    except loader.ValidationError as exc:
        return _report_invalid(loader.ValidationError(exc.errors, str(args.file)))
    except (OSError, ValueError, TargetError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(result.summary())
    for finding in result.findings:
        print(f"saved {fuzz.save(finding, args.output)}")
    if result.problem:
        return 2
    return 1 if result.findings else 0


def _is_loopback(host: str) -> bool:
    import ipaddress

    if host in ("", "localhost"):
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _report_invalid(exc: Exception) -> int:
    print(f"invalid experiment file:\n{exc}", file=sys.stderr)
    return 2


def _init(args: argparse.Namespace) -> int:
    try:
        written = scaffold.create(args.directory, force=args.force)
    except (ValueError, FileExistsError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for path in written:
        print(f"created  {path.relative_to(Path.cwd())}")
    print(f"\nNext: achaos run {Path(args.directory, 'experiments').as_posix()}")
    print("One of the three experiments finds a weakness on purpose. Fix agent.py, or point it at your own agent.")
    return 0


def _validate(args: argparse.Namespace) -> int:
    paths = [p for f in args.files for p in (sorted(f.rglob("*.yaml")) if f.is_dir() else [f])]
    invalid = 0
    for path in paths:
        try:
            doc = loader.read(path)
            if isinstance(doc, dict) and doc.get("kind") == "McpProxy":
                loader.load_proxy_config(path)
            else:
                loader.load(path, entrypoint=args.target)
            print(f"ok       {path}")
        except loader.ValidationError as exc:
            invalid += 1
            print(f"invalid  {exc}")
    print(f"{len(paths)} file(s), {invalid} invalid")
    return 1 if invalid else 0


def _mcp_proxy(args: argparse.Namespace) -> int:
    import asyncio
    import signal

    from agentic_chaos_security.mcp import McpChaosProxy, StdioEndpoint
    from agentic_chaos_security.runtime import Session, bound

    command = args.server[1:] if args.server[:1] == ["--"] else args.server
    if not command and not args.upstream:
        print("error: give --upstream URL (HTTP) or -- followed by the server command (stdio)", file=sys.stderr)
        return 2
    fault_list, probe_list, seed = loader.load_proxy_config(args.faults)
    session = Session(fault_list, seed=seed)

    async def serve() -> None:
        with bound(session):
            if args.upstream:
                from agentic_chaos_security.mcp.http import McpHttpProxy

                host, _, port = args.listen.rpartition(":")
                if not _is_loopback(host) and not args.allow_remote:
                    raise SystemExit(
                        f"refusing to listen on {host}: the proxy forwards credentials and has no authentication; "
                        "use --allow-remote if this is intended"
                    )
                proxy_http = McpHttpProxy(args.upstream)
                server = await proxy_http.serve(host or "127.0.0.1", int(port))
                print(f"[agentic-chaos] MCP chaos proxy listening on {proxy_http.url}", file=sys.stderr)
                stop = asyncio.Event()
                for name in ("SIGINT", "SIGTERM"):
                    try:  # POSIX: stop cleanly so probes run and the trace is written
                        asyncio.get_running_loop().add_signal_handler(getattr(signal, name), stop.set)
                    except (NotImplementedError, AttributeError, RuntimeError):
                        pass  # Windows: Ctrl-C raises KeyboardInterrupt instead
                async with server:
                    await stop.wait()
            else:
                proxy = McpChaosProxy(command)
                await proxy.start(await StdioEndpoint().open())
                await proxy.wait()

    try:
        asyncio.run(serve())
    except KeyboardInterrupt:
        pass
    results = [p(session.trace) for p in probe_list]
    for r in results:  # stdout belongs to the MCP protocol; report on stderr
        print(f"[agentic-chaos] {'PASS' if r.passed else 'FAIL'} {r.name} {r.detail}".rstrip(), file=sys.stderr)
    if args.trace:
        report: Any = {"probes": [r.to_dict() for r in results], "trace": session.trace.to_dict()}
        if not args.no_redact:
            report = redact(report)
        args.trace.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 0 if all(r.passed for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
