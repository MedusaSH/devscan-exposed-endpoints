"""
Tests pour le module endpoints
"""

import pytest
from pathlib import Path
from devscan.scanner.endpoints import EndpointLoader


def test_endpoint_loader_load():
    """Test le chargement des endpoints depuis le fichier YAML."""
    loader = EndpointLoader()
    endpoints = loader.load()

    assert len(endpoints) > 0
    assert all("path" in ep for ep in endpoints)
    assert all("risk" in ep for ep in endpoints)


def test_endpoint_loader_get_all_paths():
    """Test la récupération de tous les chemins."""
    loader = EndpointLoader()
    paths = loader.get_all_paths()

    assert len(paths) > 0
    assert all(isinstance(path, str) for path in paths)
    assert "/actuator" in paths or "/debug" in paths


def test_endpoint_loader_get_by_risk():
    """Test le filtrage par niveau de risque."""
    loader = EndpointLoader()
    critical_endpoints = loader.get_by_risk("critical")

    assert len(critical_endpoints) > 0
    assert all(ep.get("risk", "").lower() == "critical" for ep in critical_endpoints)


def test_endpoint_loader_get_by_category():
    """Test le filtrage par catégorie."""
    loader = EndpointLoader()
    spring_endpoints = loader.get_by_category("spring")

    assert len(spring_endpoints) > 0
    assert all(ep.get("category", "").lower() == "spring" for ep in spring_endpoints)


def test_endpoint_loader_get_endpoint_info():
    """Test la récupération d'informations sur un endpoint spécifique."""
    loader = EndpointLoader()
    info = loader.get_endpoint_info("/actuator/env")

    if info:
        assert info["path"] == "/actuator/env"
        assert "risk" in info
        assert "description" in info


def test_endpoint_loader_count():
    """Test le comptage des endpoints."""
    loader = EndpointLoader()
    count = loader.count

    assert count > 0
    assert isinstance(count, int)


def test_endpoint_loader_custom_file(tmp_path):
    """Test le chargement depuis un fichier personnalisé."""
    custom_file = tmp_path / "custom_endpoints.yaml"
    custom_file.write_text(
        """
- path: "/test"
  risk: "high"
  category: "test"
  description: "Test endpoint"
"""
    )

    loader = EndpointLoader(str(custom_file))
    endpoints = loader.load()

    assert len(endpoints) == 1
    assert endpoints[0]["path"] == "/test"

