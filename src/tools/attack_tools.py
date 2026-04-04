import json
from pydantic import BaseModel, Field
from src.utils.logger import get_logger

logger = get_logger(__name__)


class ATTACKLookupInput(BaseModel):
    """
    Defines what input this tool accepts.
    The AI passes a technique ID like T1059.001
    and gets back full details about that technique.
    """
    technique_id: str = Field(
        description="MITRE ATT&CK technique ID e.g. T1059.001"
    )


# Local ATT&CK database
# In production connect to the official MITRE ATT&CK
# TAXII server at:
# https://attack.mitre.org/resources/attack-data-and-tools/

ATTACK_DATABASE = {
    "T1071.001": {
        "name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "description": (
            "Adversaries communicate using HTTP or HTTPS "
            "to blend malicious C2 traffic with legitimate "
            "web traffic to avoid detection."
        ),
        "detection": [
            "Monitor unusual outbound HTTPS to new destinations",
            "Analyze JA3 TLS fingerprints for known malicious clients",
            "Look for consistent beaconing intervals in traffic"
        ],
        "mitigations": [
            "Network intrusion detection and prevention systems",
            "SSL/TLS inspection at network perimeter",
            "Restrict outbound traffic to known destinations"
        ]
    },
    "T1059.001": {
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "description": (
            "Adversaries abuse PowerShell commands and scripts "
            "to execute malicious code. Often use encoded commands "
            "with -enc flag to bypass command line logging."
        ),
        "detection": [
            "Enable PowerShell Script Block Logging (Event ID 4104)",
            "Alert on -encodedcommand or -enc flags in command line",
            "Monitor PowerShell spawned by unusual parent processes"
        ],
        "mitigations": [
            "PowerShell Constrained Language Mode",
            "AMSI integration for real time script scanning",
            "Application control policies"
        ]
    },
    "T1566.001": {
        "name": "Phishing: Spearphishing Attachment",
        "tactic": "Initial Access",
        "description": (
            "Adversaries send spearphishing emails with malicious "
            "attachments to gain initial access to victim systems."
        ),
        "detection": [
            "Email gateway scanning for malicious attachments",
            "Monitor Office documents spawning child processes",
            "User reporting mechanisms for suspicious emails"
        ],
        "mitigations": [
            "Anti-phishing and email filtering solutions",
            "Disable macros in Office documents from internet",
            "Security awareness training for users"
        ]
    },
    "T1078": {
        "name": "Valid Accounts",
        "tactic": "Defense Evasion / Persistence",
        "description": (
            "Adversaries use compromised credentials of existing "
            "accounts to bypass access controls and blend in "
            "with normal user activity."
        ),
        "detection": [
            "Monitor for unusual account activity and login times",
            "Alert on impossible travel scenarios",
            "Behavioral analytics for account anomalies"
        ],
        "mitigations": [
            "Multi-factor authentication on all accounts",
            "Privileged account management",
            "Regular access reviews and certifications"
        ]
    }
}


def lookup_attack_technique(technique_id: str) -> str:
    """
    Look up MITRE ATT&CK technique details by ID.

    The AI agent calls this when it observes a behavior
    and needs to map it to ATT&CK for structured analysis.

    Returns a JSON string with:
    - name: full technique name
    - tactic: which kill chain phase this belongs to
    - description: what attackers do with this technique
    - detection: how to detect it in your environment
    - mitigations: how to prevent or stop it
    """
    logger.info(f"ATT&CK lookup: {technique_id}")

    # Handle both uppercase and lowercase input
    technique = ATTACK_DATABASE.get(technique_id.upper())

    if not technique:
        return json.dumps({
            "technique_id": technique_id,
            "status": "Not found in local database",
            "recommendation": (
                f"Check https://attack.mitre.org/techniques/"
                f"{technique_id} for full details"
            )
        })

    return json.dumps({
        "technique_id": technique_id,
        **technique
    })
