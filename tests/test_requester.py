"""
Tests pour le module requester
"""

import pytest
import asyncio
from devscan.scanner.requester import HTTPRequester


@pytest.mark.asyncio
async def test_requester_check_endpoint_404():
    """Test la vérification d'un endpoint inexistant."""
    requester = HTTPRequester(timeout=2.0)

    # Utiliser une URL qui retourne probablement 404
    result = await requester.check_endpoint("https://httpbin.org", "/nonexistent-endpoint-12345")

    assert "path" in result
    assert "status_code" in result
    assert "accessible" in result
    assert result["status_code"] == 404
    assert result["accessible"] is False


@pytest.mark.asyncio
async def test_requester_check_endpoint_timeout():
    """Test le timeout d'une requête."""
    requester = HTTPRequester(timeout=0.1)

    # Utiliser une URL qui va timeout
    result = await requester.check_endpoint("https://httpbin.org", "/delay/5")

    assert "error" in result
    assert result["error"] == "timeout" or "timeout" in result.get("error", "")


@pytest.mark.asyncio
async def test_requester_check_multiple_endpoints():
    """Test la vérification de plusieurs endpoints."""
    requester = HTTPRequester(timeout=2.0)

    paths = ["/status/200", "/status/404", "/status/500"]

    results = await requester.check_multiple_endpoints("https://httpbin.org", paths, max_concurrent=3)

    assert len(results) == 3
    assert all("path" in r for r in results)
    assert all("status_code" in r for r in results)


def test_requester_detect_indicators():
    """Test la détection d'indicateurs dans le contenu."""
    requester = HTTPRequester()

    content = "This contains a password: secret123 and an api_key: abc123"
    headers = {"X-Powered-By": "PHP/7.4"}

    indicators = requester._detect_indicators(content, headers)

    assert "contains_password" in indicators
    assert "contains_api_key" in indicators
    assert "x-powered-by-header" in indicators


def test_requester_detect_json_response():
    """Test la détection d'une réponse JSON."""
    requester = HTTPRequester()

    content = '{"key": "value", "status": "ok"}'
    headers = {}

    indicators = requester._detect_indicators(content, headers)

    assert "json_response" in indicators


def test_requester_detect_xml_response():
    """Test la détection d'une réponse XML."""
    requester = HTTPRequester()

    content = "<root><item>value</item></root>"
    headers = {}

    indicators = requester._detect_indicators(content, headers)

    assert "xml_response" in indicators

