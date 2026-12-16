# Copyright 2025 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""HTTP client for making requests to the SecOps SOAR API."""

import json
import ssl
import urllib.parse
from typing import Any

import httpx

from logger_utils import get_logger
from secops_soar_mcp.utils import consts

logger = get_logger(__name__)


_MAX_ERROR_DETAIL = 500
# Use a 300 s timeout rather than httpx's 5 s default so synchronous SOAR
# actions and large case queries do not time out prematurely.
_DEFAULT_TIMEOUT = httpx.Timeout(300.0)
_UNSENT_ERRORS = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.PoolTimeout,
    httpx.InvalidURL,
    httpx.UnsupportedProtocol,
)


class SoarApiError(Exception):
    """A SOAR API request failed with an HTTP error status or a transport error."""


def _error_detail(response: httpx.Response) -> str:
    """Returns ': <start of the response body>' for an error message, or ''."""
    try:
        body = response.text.strip()
    except (httpx.HTTPError, UnicodeDecodeError, LookupError):
        return ""
    if not body:
        return ""
    if len(body) > _MAX_ERROR_DETAIL:
        body = body[:_MAX_ERROR_DETAIL] + "..."
    return ": " + body


def _find_ssl_error(error: BaseException) -> ssl.SSLError | None:
    """Returns the first ssl.SSLError in an exception's cause/context chain."""
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        if isinstance(current, ssl.SSLError):
            return current
        seen.add(id(current))
        current = (
            current.__cause__
            if current.__cause__ is not None
            else (None if current.__suppress_context__ else current.__context__)
        )
    return None


def _transport_error_message(method: str, path: str, error: Exception) -> str:
    """Describes a transport failure without the URL, which httpx can include
    in exception messages together with the query string."""
    reason = type(error).__name__
    strerror = getattr(error, "strerror", None)
    if strerror:
        reason += f" ({strerror})"
    message = f"SOAR API {method} {path} failed: {reason}"
    # A request that never connected cannot have changed anything. Any other
    # failure may come after SOAR received the request, so a write may have run.
    if method != "GET" and not isinstance(error, _UNSENT_ERRORS):
        message += (
            ". The request may have reached SOAR, so the outcome is unknown;"
            " check SOAR before retrying."
        )
    return message


class HttpClient:
    """HTTP client for making requests to the SecOps SOAR API."""

    def __init__(self, base_url: str, app_key: str):
        self.base_url = base_url
        self.app_key = app_key
        self._session = None

    @staticmethod
    def _validate_endpoint(endpoint: str) -> str:
        """Validates that an API endpoint is a normalized relative path."""
        if not isinstance(endpoint, str) or not endpoint:
            raise ValueError("Invalid SOAR endpoint: expected non-empty string.")
        if not endpoint.startswith("/") or endpoint.startswith("//"):
            raise ValueError(
                "Invalid SOAR endpoint: expected relative path starting with '/'."
            )
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in endpoint):
            raise ValueError(
                "Invalid SOAR endpoint: unexpected whitespace or control characters."
            )
        if "#" in endpoint or "\\" in endpoint:
            raise ValueError("Invalid SOAR endpoint: unexpected path characters.")

        raw_path, _, _ = endpoint.partition("?")
        for seg in raw_path.split("/")[1:]:
            if seg in (".", "..") or ".." in seg:
                raise ValueError(
                    "Invalid SOAR endpoint: normalized relative path required."
                )
            current = seg
            for _ in range(4):
                unquoted = urllib.parse.unquote(current)
                if (
                    unquoted in (".", "..")
                    or ".." in unquoted
                    or any(ch in unquoted for ch in ("/", "\\", "?", "#"))
                    or any(
                        ord(ch) < 0x20 or ord(ch) == 0x7F for ch in unquoted
                    )
                ):
                    raise ValueError(
                        "Invalid SOAR endpoint: normalized relative path required."
                    )
                if unquoted == current:
                    break
                current = unquoted
            else:
                if urllib.parse.unquote(current) != current:
                    raise ValueError(
                        "Invalid SOAR endpoint: normalized relative path required."
                    )
        return endpoint

    def _get_session(self) -> httpx.AsyncClient:
        if self._session is None:
            # Keep follow_redirects=False so custom AppKey headers are never
            # forwarded across redirects (httpx only strips standard auth
            # headers on cross-origin redirects).
            self._session = httpx.AsyncClient(
                trust_env=True,
                follow_redirects=False,
                timeout=_DEFAULT_TIMEOUT,
            )
        return self._session

    async def _get_headers(self):
        headers = {}
        if self.app_key:
            headers["AppKey"] = self.app_key
        return headers

    async def get(
        self,
        endpoint: str,
        params: dict[str, Any] | None = None,
    ):
        """Makes a GET request to the specified endpoint.

        Args:
            endpoint: The API endpoint to send the request to.
            params: Query parameters as a dictionary.

        Returns:
            The response as a JSON object, or None if the response body is
            empty or not JSON.

        Raises:
            SoarApiError: The API returned an HTTP error status, or the
                request failed in transport (connection error, timeout).
        """
        return await self._request("GET", endpoint, params=params)

    async def post(
        self,
        endpoint: str,
        req: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ):
        """Makes a POST request to the specified endpoint.

        Args:
            endpoint: The API endpoint to send the request to.
            req: The request body as a dictionary.
            params: Query parameters as a dictionary.

        Returns:
            The response as a JSON object, or None if the response body is
            empty or not JSON.

        Raises:
            SoarApiError: The API returned an HTTP error status, or the
                request failed in transport (connection error, timeout).
        """
        return await self._request("POST", endpoint, json=req, params=params)

    async def patch(
        self,
        endpoint: str,
        req: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ):
        """Makes a PATCH request to the specified endpoint.

        Args:
            endpoint: The API endpoint to send the request to.
            req: The request body as a dictionary.
            params: Query parameters as a dictionary.

        Returns:
            The response as a JSON object, or None if the response body is
            empty or not JSON.

        Raises:
            SoarApiError: The API returned an HTTP error status, or the
                request failed in transport (connection error, timeout).
        """
        return await self._request("PATCH", endpoint, json=req, params=params)

    async def _request(self, method: str, endpoint: str, **kwargs: Any):
        endpoint = self._validate_endpoint(endpoint)
        # The query string can carry page tokens; keep it out of error text.
        path = endpoint.partition("?")[0]
        if not self.base_url:
            raise SoarApiError(
                f"SOAR URL is not configured; set the {consts.ENV_SOAR_URL} "
                "environment variable."
            )
        headers = await self._get_headers()
        send = getattr(self._get_session(), method.lower())
        request_kwargs = kwargs.copy()
        try:
            url: str | httpx.URL = self.base_url + endpoint
            # httpx replaces an inline query string when params is passed;
            # merge them so inline query filters (such as $select) stay intact.
            if "?" in endpoint and request_kwargs.get("params") is not None:
                url = httpx.URL(url).copy_merge_params(request_kwargs.pop("params"))
            response = await send(url, headers=headers, **request_kwargs)
            try:
                response.raise_for_status()
            except httpx.HTTPStatusError as e:
                status = (
                    f"HTTP {response.status_code} {response.reason_phrase}"
                ).rstrip()
                # Skip redirect bodies because they often echo the Location URL.
                detail = (
                    "" if 300 <= response.status_code < 400 else _error_detail(response)
                )
                raise SoarApiError(
                    f"SOAR API {method} {path} returned {status}{detail}"
                ) from e
            data = response.content
            charset = response.charset_encoding or "utf-8"
        except ssl.SSLError:
            # Don't mask certificate configuration problems as a plain
            # "no data" result; callers need to see and report on these.
            raise
        except (httpx.ConnectError, httpx.ProxyError) as e:
            ssl_error = _find_ssl_error(e)
            if ssl_error is not None:
                raise ssl_error from None
            raise SoarApiError(_transport_error_message(method, path, e)) from e
        except (httpx.HTTPError, httpx.InvalidURL, TimeoutError) as e:
            raise SoarApiError(_transport_error_message(method, path, e)) from e
        if not data.strip():
            return None
        try:
            return json.loads(data.decode(charset))
        except (ValueError, LookupError) as e:
            logger.debug("Response from %s %s is not JSON: %s", method, path, e)
            return None

    async def close(self):
        if self._session is not None:
            await self._session.aclose()
