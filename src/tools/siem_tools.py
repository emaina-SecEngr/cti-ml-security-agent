import json
import re
from pydantic import BaseModel, Field
from src.utils.logger import get_logger

logger = get_logger(__name__)


class SIEMQueryInput(BaseModel):
    """
    Defines what input the SIEM query tool accepts.
    The AI agent passes a natural language query
    and optionally how many hours back to search.
    """
    query: str = Field(
        description="Search query for SIEM events"
    )
    time_range_hours: int = Field(
        default=72,
        description="How many hours back to search. Default 72."
    )


# Mock SIEM events database
# Simulates what a real Splunk or Sentinel query returns
#
# In production replace with real API calls:
#
# Splunk REST API:
# https://docs.splunk.com/Documentation/Splunk/latest/RESTREF
#
# Microsoft Sentinel:
# Azure Monitor Logs REST API
#
# IBM QRadar:
# https://developer.ibm.com/qradar

MOCK_SIEM_EVENTS = {
    "185.220.101.45": [
        {
            "timestamp": "2025-03-29T02:17:43Z",
            "event_type": "network_connection",
            "source_ip": "10.0.0.155",
            "destination_ip": "185.220.101.45",
            "destination_port": 443,
            "bytes_transferred": 48291,
            "process": "svchost.exe",
            "user": "jsmith",
            "hostname": "WKSTN-JSMITH-01"
        },
        {
            "timestamp": "2025-03-29T02:31:15Z",
            "event_type": "powershell_execution",
            "source_ip": "10.0.0.155",
            "command": "powershell -enc JABjAGwAaQBlAG4AdA...",
            "user": "jsmith",
            "hostname": "WKSTN-JSMITH-01",
            "alert_note": "Base64 encoded PowerShell - suspicious"
        }
    ]
}


def query_siem(query: str, time_range_hours: int = 72) -> str:
    """
    Search SIEM for security events matching the query.

    The AI agent calls this after finding a suspicious IP
    to check if that IP appears in internal logs.

    Returns a JSON string with:
    - event_count: how many matching events found
    - events: list of matching security events
    - affected_users: which user accounts were involved
    - affected_endpoints: which machines were involved
    """
    logger.info(f"SIEM query: {query}")

    # Extract any IP addresses from the query string
    ip_pattern = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
    ips_in_query = re.findall(ip_pattern, query)

    # Find matching events for each IP
    results = []
    for ip in ips_in_query:
        if ip in MOCK_SIEM_EVENTS:
            results.extend(MOCK_SIEM_EVENTS[ip])

    if not results:
        return json.dumps({
            "query": query,
            "event_count": 0,
            "message": "No matching events found"
        })

    return json.dumps({
        "query": query,
        "time_range_hours": time_range_hours,
        "event_count": len(results),
        "events": results,
        "affected_users": list(set(
            e.get("user") for e in results if e.get("user")
        )),
        "affected_endpoints": list(set(
            e.get("hostname") for e in results
            if e.get("hostname")
        ))
    })
