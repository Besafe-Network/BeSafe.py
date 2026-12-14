"""besafe.py — official Python client for the BeSafe Network Developer API v2.

Cross-platform safety intelligence and enforcement for Discord & VRChat
communities.

Quick start (sync)::

    import besafe

    client = besafe.Client(api_key="bs_your_key")
    check = client.users.check("123456789012345678")
    if check["isThreat"]:
        print("Threat:", check["threatLevel"])

Quick start (async, e.g. inside a discord.py bot)::

    import besafe

    client = besafe.AsyncClient(api_key="bs_your_key")
    check = await client.users.check("123456789012345678")
"""

from .async_client import AsyncClient
from .client import Client, DEFAULT_BASE_URL
from .errors import BeSafeApiError, BeSafeNetworkError
from .types import *  # noqa: F401,F403 - re-export all TypedDicts
from . import types as types

# Alias mirroring the JS SDK class name, for users porting code.
BeSafeClient = Client
BeSafeAsyncClient = AsyncClient

__version__ = "1.0.0"
__all__ = [
    "Client",
    "AsyncClient",
    "BeSafeClient",
    "BeSafeAsyncClient",
    "BeSafeApiError",
    "BeSafeNetworkError",
    "DEFAULT_BASE_URL",
    "types",
    "__version__",
]
