"""
Tests pour le module classifier
"""

import pytest
from devscan.scanner.classifier import RiskClassifier


def test_risk_classifier_classify_200():
    """Test la classification d'un endpoint accessible (200)."""
    classifier = RiskClassifier()

    scan_result = {
        "status_code": 200,
        "accessible": True,
        "indicators": ["contains_environment"],
    }

    endpoint_info = {
        "path": "/actuator/env",
        "risk": "critical",
        "description": "Test endpoint",
    }

    result = classifier.classify(scan_result, endpoint_info)

    assert "risk" in result
    assert "risk_score" in result
    assert "notes" in result
    assert result["risk"] in ["critical", "high", "medium", "low"]


def test_risk_classifier_classify_404():
    """Test la classification d'un endpoint non trouvé (404)."""
    classifier = RiskClassifier()

    scan_result = {
        "status_code": 404,
        "accessible": False,
        "indicators": [],
    }

    result = classifier.classify(scan_result)

    assert result["risk"] == "low"


def test_risk_classifier_classify_401():
    """Test la classification d'un endpoint protégé (401)."""
    classifier = RiskClassifier()

    scan_result = {
        "status_code": 401,
        "accessible": True,
        "indicators": [],
    }

    endpoint_info = {"risk": "critical"}

    result = classifier.classify(scan_result, endpoint_info)

    # Un endpoint critique protégé devrait être classé comme "high"
    assert result["risk"] in ["high", "medium"]


def test_risk_classifier_classify_critical_indicators():
    """Test la détection d'indicateurs critiques."""
    classifier = RiskClassifier()

    scan_result = {
        "status_code": 200,
        "accessible": True,
        "indicators": ["contains_password", "contains_secret"],
    }

    result = classifier.classify(scan_result)

    assert result["risk"] == "critical"


def test_risk_classifier_risk_scores():
    """Test que les scores de risque sont corrects."""
    classifier = RiskClassifier()

    assert classifier.RISK_SCORES["critical"] == 4
    assert classifier.RISK_SCORES["high"] == 3
    assert classifier.RISK_SCORES["medium"] == 2
    assert classifier.RISK_SCORES["low"] == 1

