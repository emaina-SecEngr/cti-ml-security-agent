from pydantic import BaseModel, Field
from src.utils.logger import get_logger

logger = get_logger(__name__)


class EndpointActionInput(BaseModel):
    """
    Defines what input this tool accepts.
    The AI must specify which endpoint and what action.
    Pydantic validates both before anything executes.
    """
    endpoint_id: str = Field(
        description="Hostname or IP of the endpoint to act on"
    )
    action: str = Field(
        description=(
            "Action to take on the endpoint. "
            "Choose from: "
            "isolate - blocks all network access, "
            "scan - starts forensic scan, "
            "collect_artifacts - collects memory and disk evidence"
        )
    )


def take_endpoint_action(endpoint_id: str, action: str) -> str:
    """
    Execute a containment or investigation action
    on a compromised endpoint.

    The AI agent calls this ONLY after confirming
    compromise through SIEM evidence.

    Three available actions:

    isolate:
        Blocks all network access to the endpoint.
        The machine cannot communicate with anything
        except the EDR management platform.
        Use when compromise is confirmed.

    scan:
        Starts a full forensic scan of the endpoint.
        Examines running processes, network connections,
        registry keys, and filesystem for malicious activity.
        Use to gather more evidence.

    collect_artifacts:
        Collects a memory dump, process list,
        network connections, and suspicious files.
        Use to preserve evidence for forensic analysis.

    In production replace with real API calls:

    CrowdStrike Falcon API:
        falcon.hosts.action(
            action_name='contain',
            ids=[device_id]
        )

    Microsoft Defender for Endpoint API:
        POST /api/machines/{id}/isolate
    """
    logger.info(f"Endpoint action: {action} on {endpoint_id}")

    # Define response messages for each action
    responses = {
        "isolate": (
            f"SUCCESS: Endpoint {endpoint_id} ISOLATED.\n"
            f"Network access revoked via EDR API.\n"
            f"EDR management channel preserved.\n"
            f"P1 incident ticket created automatically.\n"
            f"On-call analyst notified via PagerDuty."
        ),
        "scan": (
            f"SUCCESS: Forensic scan started on {endpoint_id}.\n"
            f"Scanning: running processes, network connections,\n"
            f"registry keys, and filesystem for threats.\n"
            f"Estimated completion time: 15 minutes.\n"
            f"Results sent to case management system."
        ),
        "collect_artifacts": (
            f"SUCCESS: Artifact collection started on {endpoint_id}.\n"
            f"Collecting: memory dump, process list,\n"
            f"active network connections, suspicious files.\n"
            f"Artifacts preserved for forensic analysis."
        )
    }

    # Return the response or an error for unknown actions
    return responses.get(
        action,
        f"ERROR: Unknown action '{action}'.\n"
        f"Valid actions are: isolate, scan, collect_artifacts"
    )
