import logging
from datetime import datetime
from rich.logging import RichHandler


def get_logger(name: str) -> logging.Logger:
    """
    Create a logger with beautiful Rich formatting.
    Called by every other file that needs logging.
    
    Usage in other files:
        from src.utils.logger import get_logger
        logger = get_logger(__name__)
        logger.info("Something happened")
    """
    logger = logging.getLogger(name)

    if not logger.handlers:
        # RichHandler makes log output colorful and readable
        handler = RichHandler(
            rich_tracebacks=True,
            show_path=False
        )
        formatter = logging.Formatter(
            "%(message)s",
            datefmt="[%Y-%m-%d %H:%M:%S]"
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)

    return logger


class InvestigationLogger:
    """
    Records every action taken during an investigation.
    
    This is your audit trail - every tool call, every
    decision, every action gets recorded here with
    a timestamp for compliance and review.
    """

    def __init__(self, incident_id: str):
        self.incident_id = incident_id
        self.logger = get_logger(f"investigation.{incident_id}")
        self.events = []

    def log_action(self, agent: str, action: str,
                   details: dict = None):
        """Record an agent action with full context"""
        event = {
            "timestamp": datetime.utcnow().isoformat(),
            "incident_id": self.incident_id,
            "agent": agent,
            "action": action,
            "details": details or {}
        }
        self.events.append(event)
        self.logger.info(f"[{agent}] {action}")

    def get_audit_trail(self) -> list:
        """Return complete audit trail for compliance"""
        return self.events
    
    