import json
from pydantic import BaseModel, Field
from src.utils.logger import get_logger

logger = get_logger(__name__)


class IPReputationInput(BaseModel):
    """
    Defines exactly what input this tool accepts.
    Pydantic validates the input before the tool runs.
    If the AI passes a bad input - pydantic blocks it.
    """
    ip_address: str = Field(
        description="IPv4 address to check for threat intelligence"
    )


# Mock threat intelligence database
# In production replace this with real API calls:
#
# VirusTotal API:
# https://developers.virustotal.com/reference
#
# AbuseIPDB API:
# https://www.abuseipdb.com/api
#
# Shodan API:
# https://developer.shodan.io/api

MOCK_IP_INTEL = {
    "185.220.101.45": {
        "malicious_score": 94,
        "threat_actor": "Lazarus Group (DPRK)",
        "role": "Command and Control server",
        "campaigns": ["Operation DreamJob"],
        "first_seen": "2024-08-15",
        "last_seen": "2025-03-28",
        "associated_malware": ["BLINDINGCAN"],
        "targeted_sectors": ["Financial", "Cryptocurrency"]
    },
    "45.33.32.156": {
        "malicious_score": 67,
        "threat_actor": "Unknown",
        "role": "Scanning infrastructure",
        "first_seen": "2025-01-10",
        "last_seen": "2025-03-30"
    },
    "10.0.0.155": {
        "malicious_score": 5,
        "threat_actor": None,
        "role": "Internal corporate workstation",
        "note": "Internal address - low risk"
    }
}


def check_ip_reputation(ip_address: str) -> str:
    """
    Check threat intelligence for an IP address.

    The AI agent calls this tool when it needs to
    know if an IP address is malicious.

    Returns a JSON string with:
    - malicious_score: 0-100 (higher = more dangerous)
    - threat_actor: who operates this IP
    - campaigns: attacks this IP was involved in
    - risk_level: HIGH / MEDIUM / LOW assessment
    """
    logger.info(f"Checking IP reputation: {ip_address}")

    intel = MOCK_IP_INTEL.get(ip_address)

    if not intel:
        return json.dumps({
            "ip": ip_address,
            "status": "No threat intelligence found",
            "malicious_score": 0,
            "recommendation": "Monitor - no immediate action required"
        })

    # Assign risk level based on score
    risk_level = (
        "HIGH RISK - Immediate investigation required"
        if intel["malicious_score"] > 80
        else "MEDIUM RISK - Monitor closely"
        if intel["malicious_score"] > 50
        else "LOW RISK"
    )

    return json.dumps({
        "ip": ip_address,
        **intel,
        "risk_level": risk_level
    })
