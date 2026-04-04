import os
from dotenv import load_dotenv

# This line reads your .env file and loads
# your API keys into the program automatically
load_dotenv()


class Settings:

    # Your Claude AI API key
    # Loaded from .env file - never hardcoded
    ANTHROPIC_API_KEY: str = os.getenv("ANTHROPIC_API_KEY", "")

    # Which Claude model to use
    LLM_MODEL: str = "claude-sonnet-4-20250514"

    # Temperature 0 means consistent responses
    # Higher temperature = more creative but less consistent
    # For security analysis we always want 0
    LLM_TEMPERATURE: float = 0.0

    # Maximum words Claude can respond with
    LLM_MAX_TOKENS: int = 2048

    # How many steps the agent can take before stopping
    # Prevents infinite loops
    MAX_ITERATIONS: int = int(os.getenv("MAX_AGENT_ITERATIONS", "15"))

    # Shows agent thinking steps in terminal
    # Very useful for learning and debugging
    VERBOSE_MODE: bool = True

    # Logging level - INFO shows important messages
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")

    # development or production
    ENVIRONMENT: str = os.getenv("ENVIRONMENT", "development")

    @classmethod
    def validate(cls):
        """
        Check that required settings exist before running.
        Called at startup so you get a clear error message
        instead of a confusing crash later.
        """
        if not cls.ANTHROPIC_API_KEY:
            raise ValueError(
                "\n\nANTHROPIC_API_KEY not found!\n"
                "Steps to fix:\n"
                "1. Open your .env file\n"
                "2. Replace your_real_key_goes_here\n"
                "   with your actual key from\n"
                "   https://console.anthropic.com\n"
                "3. Save the file\n"
            )
        print("Configuration validated successfully")
        return True


# Create one instance used everywhere in the project
settings = Settings()
