"""Exception types raised by the besafe.py client."""

from typing import Any, Optional


class BeSafeApiError(Exception):
    """Raised for non-2xx API responses.

    Attributes:
        status_code: The HTTP status code returned by the API.
        response_body: The parsed (or raw) response body.
        endpoint: The method + path that failed, e.g. ``POST /bans``.
    """

    def __init__(self, status_code: int, body: Any, endpoint: str) -> None:
        server_message = None
        if isinstance(body, dict) and isinstance(body.get("error"), str):
            server_message = body["error"]
        if not server_message:
            server_message = f"HTTP {status_code}"
        super().__init__(f"BeSafe API error on {endpoint}: {server_message}")
        self.status_code: int = status_code
        self.response_body: Any = body
        self.endpoint: str = endpoint


class BeSafeNetworkError(Exception):
    """Raised when the request never reached the API (network failure, DNS, timeout)."""

    def __init__(self, message: str) -> None:
        super().__init__(f"BeSafe network error: {message}")


# Common aliases so users can catch either naming style.
ApiError = BeSafeApiError
NetworkError = BeSafeNetworkError

__all__ = [
    "BeSafeApiError",
    "BeSafeNetworkError",
    "ApiError",
    "NetworkError",
]
