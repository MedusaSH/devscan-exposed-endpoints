"""
Tests pour le module report
"""

import json
import tempfile
from pathlib import Path
from devscan.scanner.report import ReportGenerator


def test_report_generator_generate():
    """Test la génération d'un rapport."""
    generator = ReportGenerator()

    detected_endpoints = [
        {
            "path": "/actuator/env",
            "url": "https://example.com/actuator/env",
            "status_code": 200,
            "accessible": True,
            "risk": "critical",
            "risk_score": 4,
            "notes": "Test endpoint",
            "indicators": ["contains_environment"],
            "response_time": 0.5,
            "content_type": "application/json",
            "content_length": 100,
        },
        {
            "path": "/health",
            "url": "https://example.com/health",
            "status_code": 200,
            "accessible": True,
            "risk": "low",
            "risk_score": 1,
            "notes": "Health check",
            "indicators": [],
            "response_time": 0.1,
            "content_type": "text/plain",
            "content_length": 10,
        },
    ]

    report = generator.generate(
        target="https://example.com",
        detected_endpoints=detected_endpoints,
    )

    assert report["target"] == "https://example.com"
    assert "scan_timestamp" in report
    assert "detected_endpoints" in report
    assert "summary" in report

    assert len(report["detected_endpoints"]) == 2
    assert report["summary"]["critical"] == 1
    assert report["summary"]["low"] == 1
    assert report["summary"]["total"] == 2


def test_report_generator_calculate_summary():
    """Test le calcul du résumé."""
    generator = ReportGenerator()

    detected_endpoints = [
        {"risk": "critical"},
        {"risk": "high"},
        {"risk": "medium"},
        {"risk": "low"},
        {"risk": "low"},
    ]

    summary = generator._calculate_summary(detected_endpoints)

    assert summary["critical"] == 1
    assert summary["high"] == 1
    assert summary["medium"] == 1
    assert summary["low"] == 2
    assert summary["total"] == 5


def test_report_generator_save_to_file():
    """Test la sauvegarde du rapport dans un fichier."""
    generator = ReportGenerator()

    report = {
        "target": "https://example.com",
        "detected_endpoints": [],
        "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0},
    }

    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "report.json"
        generator.save_to_file(report, str(output_path))

        assert output_path.exists()

        with open(output_path, "r", encoding="utf-8") as f:
            loaded_report = json.load(f)

        assert loaded_report["target"] == report["target"]


def test_report_generator_to_json_string():
    """Test la conversion en chaîne JSON."""
    generator = ReportGenerator()

    report = {
        "target": "https://example.com",
        "detected_endpoints": [],
        "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0},
    }

    json_string = generator.to_json_string(report)
    assert isinstance(json_string, str)

    # Vérifier que c'est du JSON valide
    loaded = json.loads(json_string)
    assert loaded["target"] == report["target"]

