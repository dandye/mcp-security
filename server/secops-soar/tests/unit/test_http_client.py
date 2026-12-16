# Copyright 2026 Google LLC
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

"""Unit tests for SecOps SOAR HttpClient session configuration."""

from unittest import mock

import httpx
import pytest
from secops_soar_mcp.http_client import HttpClient


@pytest.mark.asyncio
async def test_http_client_session_defaults():
    """Ensure HttpClient initializes AsyncClient with trust_env and no redirects."""
    client = HttpClient("https://example.com", "app-key")
    session = client._get_session()
    try:
        assert session.trust_env is True
        assert session.follow_redirects is False
        assert session.timeout == httpx.Timeout(300.0)
    finally:
        await client.close()


def test_http_client_passes_expected_args_to_async_client():
    """Ensure HttpClient passes trust_env, follow_redirects, and timeout to httpx."""
    client = HttpClient("https://example.com", "app-key")
    with mock.patch("httpx.AsyncClient") as mock_client_cls:
        session = client._get_session()
        mock_client_cls.assert_called_once_with(
            trust_env=True,
            follow_redirects=False,
            timeout=httpx.Timeout(300.0),
        )
        assert session == mock_client_cls.return_value
