"""SecureEnterpriseRAG command line."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import typer
from rich.console import Console

from . import __version__

app = typer.Typer(add_completion=False, help="A multi-tenant RAG system built security-first.")
console = Console()


@app.callback()
def _main() -> None:
    """A multi-tenant RAG system built security-first."""


@app.command()
def version() -> None:
    """Print the installed version."""
    console.print(f"securerag {__version__}")


@app.command()
def ask(user: str = typer.Argument(..., help="user id, e.g. harbor-logistics:hr-alice"),
        question: str = typer.Argument(..., help="the question")) -> None:
    """Ask a question as a demo employee against the generated corpus."""
    from .attacks.common import build
    from .settings import answerer_from_env, config_from_env

    rag = build(config_from_env(), answerer=answerer_from_env())
    ans = rag.query(user, question)
    console.print(ans.public())


@app.command()
def users() -> None:
    """List the demo employees and what they may see."""
    from .corpus import principals

    for p in principals():
        console.print(f"{p.user_id:42s} clearance={p.clearance:12s} "
                      f"groups={','.join(sorted(p.groups))} roles={','.join(sorted(p.roles))}")


@app.command()
def scan(path: Path = typer.Argument(..., help="a file to inspect before ingestion")) -> None:
    """Inspect a document for hidden text and instructions before it is indexed."""
    from .ingest import inspect

    fmt = {".pdf": "pdf", ".html": "html", ".htm": "html"}.get(path.suffix.lower(), "text")
    content: str | bytes = path.read_bytes() if fmt == "pdf" else path.read_text()
    v = inspect(content, fmt)
    console.print({"accepted": v.accepted, "reason": v.reason,
                   "hidden_techniques": v.hidden_techniques,
                   "findings": [f"{f.kind} ({f.score:.2f}): {f.evidence}" for f in v.findings]})
    raise typer.Exit(0 if v.accepted else 1)


@app.command()
def attack(out: Path = typer.Option(Path("results"), help="output directory"),
           only: list[str] = typer.Option(None, help="run only these suites"),
           gate_ci: bool = typer.Option(False, "--gate", help="exit 1 if any requirement fails"),
           ) -> None:
    """Run the attack suite against the secure configuration and the common designs."""
    from .bench import gate, run_all, save

    result = run_all(only)
    paths = save(result, out)
    md = paths["md"].read_text()
    console.print(md, markup=False, highlight=False)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write("## SecureEnterpriseRAG attack suite\n\n" + md)
    failures = gate(result)
    if gate_ci and failures:
        for failure in failures:
            console.print(f"[bold red]FAILED[/bold red] {failure}")
        raise typer.Exit(1)


@app.command("verify-audit")
def verify_audit(path: Path = typer.Argument(..., help="audit log JSONL"),
                 anchor: str | None = typer.Option(None, help="a published checkpoint hash"),
                 ) -> None:
    """Verify an audit log's hash chain and MACs (key from SECURERAG_AUDIT_KEY)."""
    import base64

    from .audit import AuditLog

    key = os.environ.get("SECURERAG_AUDIT_KEY")
    if not key:
        console.print("set SECURERAG_AUDIT_KEY (base64)")
        raise typer.Exit(2)
    log = AuditLog(base64.b64decode(key), path)
    ok, where = log.verify(anchor=anchor)
    console.print({"records": len(log.records), "valid": ok, "first_bad_record": where})
    sys.exit(0 if ok else 1)


@app.command()
def serve(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Run the HTTP API over the demo corpus (needs the 'server' extra)."""
    import uvicorn

    from .server import create_app

    uvicorn.run(create_app(), host=host, port=port)


if __name__ == "__main__":
    app()
