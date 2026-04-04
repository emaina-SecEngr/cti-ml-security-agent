from rich.console import Console
from rich.panel import Panel
from config.settings import settings
from src.agents.triage_agent import run_investigation

console = Console()


def main():
    console.print(Panel(
        "[bold cyan]CTI-ML Security Agent[/bold cyan]\n\n"
        "Autonomous Threat Intelligence Investigation System\n"
        "Built with LangChain + Claude AI\n\n"
        "[dim]github.com/emaina-SecEngr/"
        "cti-ml-security-agent[/dim]",
        border_style="cyan",
        title="Portfolio Demo"
    ))

    try:
        settings.validate()
    except ValueError as e:
        console.print(f"[bold red]{e}[/bold red]")
        return

    alert = """
    ALERT: Suspicious Outbound Communication Detected
    Severity: HIGH
    Time: 2025-03-29 02:17:43 UTC

    Source Host:  WKSTN-JSMITH-01 (10.0.0.155)
    Destination:  185.220.101.45 port 443
    Process:      svchost.exe
    User:         jsmith
    Data Volume:  60KB over 15 minutes
    Pattern:      Consistent 90-second beaconing interval

    Additional Context:
    Base64-encoded PowerShell execution observed on same
    host 14 minutes after first connection attempt.

    Investigate and determine if compromise has occurred.
    """

    run_investigation(alert)


if __name__ == "__main__":
    main()
    