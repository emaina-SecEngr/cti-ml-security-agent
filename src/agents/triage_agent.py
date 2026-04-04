from langchain.agents import AgentExecutor, create_react_agent
from langchain.tools import StructuredTool
from langchain_anthropic import ChatAnthropic
from langchain.prompts import PromptTemplate
from rich.console import Console
from rich.panel import Panel

from config.settings import settings
from src.tools.threat_intel import (
    check_ip_reputation,
    IPReputationInput
)
from src.tools.siem_tools import (
    query_siem,
    SIEMQueryInput
)
from src.tools.attack_tools import (
    lookup_attack_technique,
    ATTACKLookupInput
)
from src.tools.response_tools import (
    take_endpoint_action,
    EndpointActionInput
)
from src.utils.logger import get_logger

console = Console()
logger = get_logger(__name__)


# ================================================
# REGISTER TOOLS
# Each tool gets a name and description.
# The description is what Claude reads to decide
# WHEN to use each tool during investigation.
# Write descriptions clearly - they directly affect
# how well the agent performs.
# ================================================

tools = [
    StructuredTool.from_function(
        func=check_ip_reputation,
        name="CheckIPReputation",
        description=(
            "Check threat intelligence for an IP address. "
            "Returns malicious score 0-100, threat actor "
            "attribution, associated campaigns and malware. "
            "Use this for ANY suspicious IP that needs "
            "investigation. Higher score means more dangerous."
        ),
        args_schema=IPReputationInput
    ),
    StructuredTool.from_function(
        func=query_siem,
        name="QuerySIEM",
        description=(
            "Search SIEM for internal security events. "
            "Input an IP address, username, or hostname. "
            "Returns matching events with full context "
            "including timestamps, affected users, and "
            "affected endpoints. Use after checking threat "
            "intel to see if indicators appear internally."
        ),
        args_schema=SIEMQueryInput
    ),
    StructuredTool.from_function(
        func=lookup_attack_technique,
        name="ATTACKLookup",
        description=(
            "Look up MITRE ATT&CK technique details by ID. "
            "Returns technique name, tactic phase, description, "
            "detection methods, and mitigations. "
            "Use when mapping observed behaviors to ATT&CK. "
            "Example input: T1059.001 or T1071.001"
        ),
        args_schema=ATTACKLookupInput
    ),
    StructuredTool.from_function(
        func=take_endpoint_action,
        name="EndpointAction",
        description=(
            "Execute a containment action on an endpoint. "
            "Available actions: isolate, scan, collect_artifacts. "
            "CRITICAL: Only use this AFTER confirming compromise "
            "through SIEM evidence. Never isolate based on "
            "threat intel alone. This is a HIGH CONSEQUENCE tool."
        ),
        args_schema=EndpointActionInput
    )
]


# ================================================
# AGENT SYSTEM PROMPT
# This is the most important configuration in the
# entire project. It defines how Claude behaves
# as a security analyst.
#
# A well written prompt = accurate investigations
# A poor prompt = wrong decisions and missed threats
# ================================================

AGENT_PROMPT = """You are an autonomous CTI analyst \
in a Security Operations Center.

## Your Investigation Steps
Follow these steps in order for every alert:

1. Read the alert and identify all indicators
   - IP addresses
   - Usernames
   - Hostnames
   - Any other suspicious values

2. Check threat intelligence on every IP address found
   - Use CheckIPReputation for each IP
   - Note the malicious score and threat actor

3. Search SIEM for internal events
   - Use QuerySIEM to find related internal activity
   - Note affected users and endpoints

4. Map behaviors to MITRE ATT&CK
   - Use ATTACKLookup for relevant technique IDs
   - Identify which kill chain phase this represents

5. Determine your verdict
   - Confirmed Compromise: clear evidence of breach
   - Suspicious Activity: concerning but not confirmed
   - False Positive: benign explanation found

6. Take containment action if compromise is confirmed
   - Use EndpointAction to isolate confirmed endpoints
   - NEVER isolate without SIEM evidence first

7. Write your final summary

## Your Rules
- NEVER isolate an endpoint without SIEM evidence
- ALWAYS check threat intel before any response action
- ALWAYS map behaviors to ATT&CK technique IDs
- Document your reasoning at every single step
- If uncertain gather more evidence before acting

## End Every Investigation With This Summary
**Verdict**: Confirmed Compromise / Suspicious / False Positive
**Confidence**: High / Medium / Low
**Threat Actor**: name if attributed
**ATT&CK Techniques**: list of technique IDs observed
**Affected Assets**: list of users and endpoints
**Actions Taken**: what was done automatically
**Recommended Actions**: what needs human review

Available tools: {tools}
Tool names: {tool_names}

Alert to investigate:
{input}
{agent_scratchpad}"""


def run_investigation(alert: str) -> dict:
    """
    Run a complete CTI investigation on a security alert.

    This is the main function that main.py calls.
    Pass it an alert string and it returns a complete
    investigation result including all tool calls made
    and the final investigation report.

    Args:
        alert: The security alert text to investigate

    Returns:
        dict with 'output' (final report) and
        'intermediate_steps' (audit trail of tool calls)
    """
    settings.validate()

    # Show the incoming alert in a red panel
    console.print(Panel(
        f"[bold yellow]SECURITY ALERT RECEIVED"
        f"[/bold yellow]\n\n{alert}",
        title="CTI Agent Activated",
        border_style="red"
    ))

    # Initialize Claude as the agent brain
    llm = ChatAnthropic(
        model=settings.LLM_MODEL,
        temperature=settings.LLM_TEMPERATURE,
        max_tokens=settings.LLM_MAX_TOKENS,
        anthropic_api_key=settings.ANTHROPIC_API_KEY
    )

    # Build the agent using ReAct pattern
    # ReAct = Reasoning + Acting
    # Claude thinks -> picks tool -> uses tool ->
    # observes result -> thinks again -> repeat
    prompt = PromptTemplate.from_template(AGENT_PROMPT)
    agent = create_react_agent(llm, tools, prompt)

    # AgentExecutor manages the reasoning loop
    executor = AgentExecutor(
        agent=agent,
        tools=tools,
        verbose=settings.VERBOSE_MODE,
        max_iterations=settings.MAX_ITERATIONS,
        handle_parsing_errors=True,
        return_intermediate_steps=True
    )

    # Run the investigation
    result = executor.invoke({"input": alert})

    # Display the final report in a green panel
    console.print(Panel(
        result["output"],
        title="Investigation Complete",
        border_style="green"
    ))

    # Print the audit trail showing every tool call made
    console.print("\n[bold]Audit Trail - Every Step Taken:[/bold]")
    for i, (action, _) in enumerate(
        result.get("intermediate_steps", [])
    ):
        console.print(
            f"  Step {i+1}: "
            f"[yellow]{action.tool}[/yellow] "
            f"called with {action.tool_input}"
        )

    return result
