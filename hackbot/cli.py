import typer
from rich.console import Console
from pathlib import Path

from hackbot.config import HackBotConfig
from hackbot.command_center import CommandCenter

app = typer.Typer(name="hackbot", help="Autonomous Bug Bounty Hunting Bot")
console = Console()


@app.command()
def hunt(
    target: str = typer.Argument(..., help="Target domain (e.g., example.com or *.example.com)"),
    scope: str = typer.Option("small", "--scope", "-s", help="Scope type: small, wildcard, or freeform"),
    duration: str = typer.Option("4h", "--duration", "-d", help="Max duration (e.g., 2h, 30m)"),
    instructions: str = typer.Option("", "--instructions", "-i", help="Extra instructions for the engagement"),
    config_path: str = typer.Option("config.yaml", "--config", "-c", help="Path to config file"),
    skip_enum: bool = typer.Option(False, "--skip-enum", help="Skip recon-1 enumeration (use target as single subdomain)"),
):
    """Launch a bug bounty engagement against a target."""
    config = HackBotConfig.load(config_path)

    if not config.deepseek.api_key:
        console.print("[red]Error: DEEPSEEK_API_KEY not set. Export it or add to config.yaml[/red]")
        raise typer.Exit(1)

    from hackbot.state.engagement import EngagementState
    base = Path(config.defaults.findings_dir).resolve()
    eng_target = target.replace("://", "_").replace("/", "_").replace("*.", "wildcard_")
    engagement_dir = str(base / eng_target)
    state = EngagementState(engagement_dir)
    s = state.load()

    if s and not skip_enum:
        console.print(f"[yellow]Existing engagement found for {target} — resuming from where it left off[/yellow]")
        console.print(f"  Phase: {s.get('phase', 'unknown')}, Scope: {s.get('scope', scope)}")

    duration_hours = _parse_duration(duration)

    effective_scope = scope if skip_enum else (s.get("scope", scope) if s else scope)

    cc = CommandCenter(
        config=config,
        target=target,
        scope_type=effective_scope,
        duration_hours=duration_hours,
        instructions=instructions,
        skip_enum=skip_enum,
    )
    cc.run()


@app.command()
def resume(
    target: str = typer.Argument(..., help="Target domain to resume engagement for"),
    duration: str = typer.Option("4h", "--duration", "-d", help="Additional time budget"),
    instructions: str = typer.Option("", "--instructions", "-i", help="Extra instructions"),
    config_path: str = typer.Option("config.yaml", "--config", "-c", help="Path to config file"),
):
    """Resume a previously started engagement."""
    config = HackBotConfig.load(config_path)

    if not config.deepseek.api_key:
        console.print("[red]Error: DEEPSEEK_API_KEY not set.[/red]")
        raise typer.Exit(1)

    from hackbot.state.engagement import EngagementState
    base = Path(config.defaults.findings_dir).resolve()
    engagement_dir = str(base / target.replace("://", "_").replace("/", "_").replace("*.", "wildcard_"))
    state = EngagementState(engagement_dir)
    s = state.load()

    if not s:
        console.print(f"[yellow]No engagement found for {target}. Use 'hunt' to start one.[/yellow]")
        raise typer.Exit(1)

    duration_hours = _parse_duration(duration)
    scope_type = s.get("scope", "small")

    cc = CommandCenter(
        config=config,
        target=target,
        scope_type=scope_type,
        duration_hours=duration_hours,
        instructions=instructions,
    )
    cc.run()


@app.command()
def status(
    target: str = typer.Argument(..., help="Target domain to check status for"),
    config_path: str = typer.Option("config.yaml", "--config", "-c", help="Path to config file"),
):
    """Check engagement status."""
    config = HackBotConfig.load(config_path)
    from hackbot.state.engagement import EngagementState
    from hackbot.state.todo import TodoTracker

    base = Path(config.defaults.findings_dir).resolve()
    engagement_dir = str(base / target.replace("://", "_").replace("/", "_").replace("*.", "wildcard_"))

    state = EngagementState(engagement_dir)
    todo = TodoTracker(engagement_dir)

    s = state.load()
    if not s:
        console.print(f"[yellow]No engagement found for {target}[/yellow]")
        raise typer.Exit(1)

    console.print(f"\n[bold]Engagement: {target}[/bold]")
    console.print(f"Phase: {s.get('phase', 'unknown')}")
    console.print(f"Updated: {s.get('updated_at', 'unknown')}")

    todo_status = todo.get_status()
    if todo_status.get("items"):
        console.print("\n[bold]Todo:[/bold]")
        for item in todo_status["items"]:
            icon = {"done": "✅", "in_progress": "🔄", "pending": "⬜"}.get(item["status"], "❓")
            console.print(f"  {icon} {item['task']}")


@app.command()
def findings(
    target: str = typer.Argument(..., help="Target domain"),
    config_path: str = typer.Option("config.yaml", "--config", "-c", help="Path to config file"),
):
    """List findings for a target."""
    import json
    config = HackBotConfig.load(config_path)
    base = Path(config.defaults.findings_dir).resolve()
    engagement_dir = base / target.replace("://", "_").replace("/", "_").replace("*.", "wildcard_")
    findings_dir = engagement_dir / "findings"

    if not findings_dir.exists():
        console.print(f"[yellow]No findings for {target}[/yellow]")
        raise typer.Exit(0)

    finding_files = sorted(findings_dir.glob("*.json"))
    finding_files += sorted(findings_dir.glob("*/finding.json"))
    if not finding_files:
        console.print(f"[yellow]No findings for {target}[/yellow]")
        return
    for f in finding_files:
        try:
            data = json.loads(f.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        severity = data.get("severity", "unknown").upper()
        color = {"CRITICAL": "red", "HIGH": "bright_red", "MEDIUM": "yellow", "LOW": "green"}.get(severity, "white")
        console.print(f"  [{color}][{severity}][/{color}] {data.get('title', 'Untitled')} — {data.get('endpoint', 'N/A')}")


@app.command()
def skills():
    """List available vulnerability skills."""
    from hackbot.skills.loader import SkillLoader
    loader = SkillLoader()
    console.print("\n[bold]Available Skills:[/bold]")
    for s in loader.list_available():
        console.print(f"  • {s}")


def _parse_duration(duration_str: str) -> float:
    duration_str = duration_str.strip().lower()
    if duration_str.endswith("h"):
        return float(duration_str[:-1])
    elif duration_str.endswith("m"):
        return float(duration_str[:-1]) / 60
    elif duration_str.endswith("s"):
        return float(duration_str[:-1]) / 3600
    else:
        # Bare number: treat as seconds if > 24, otherwise hours
        val = float(duration_str)
        if val > 24:
            return val / 3600
        return val
