class BuffaloToolError(Exception):
    """Base class for BuffaloTool errors."""


class ConfigError(BuffaloToolError):
    """Raised when rule configuration is invalid or cannot be loaded."""


class LogParseError(BuffaloToolError):
    """Raised when a log line cannot be parsed."""


class SecurityError(BuffaloToolError):
    """Raised when a security check fails."""
