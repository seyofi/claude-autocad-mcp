"""Claude CAD Bridge - Saudi Engineering Edition.

POC-01: a local Model Context Protocol (MCP) server that speaks STDIO and exposes
exactly one read-only tool, ``cad_health_check``. It has no AutoCAD connection, no
drawing access, no filesystem browsing, no shell execution and no network listener.
"""

__version__ = "0.1.0"

__all__ = ["__version__"]
