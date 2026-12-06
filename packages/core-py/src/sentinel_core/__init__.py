"""Sentinel-AI detection engine: the part of Sentinel that decides what is sensitive.

Pure Python (pydantic and PyYAML only): no web framework, database or network access.
The FastAPI gateway in apps/gateway is one user of it; the planned MCP server and CLI
are others. Behaviour is pinned by the shared vectors in spec/.
"""

__version__ = "2.0.0"
