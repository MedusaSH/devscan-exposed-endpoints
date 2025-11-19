from typing import Dict, Any, Optional


class RiskClassifier:

    RISK_SCORES = {
        "critical": 4,
        "high": 3,
        "medium": 2,
        "low": 1,
    }

    def __init__(self):
        pass

    def classify(
        self, scan_result: Dict[str, Any], endpoint_info: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        base_risk = endpoint_info.get("risk", "medium") if endpoint_info else "medium"
        final_risk = self._adjust_risk(scan_result, base_risk)
        notes = self._generate_notes(scan_result, endpoint_info, final_risk)

        return {
            "risk": final_risk,
            "risk_score": self.RISK_SCORES.get(final_risk, 2),
            "notes": notes,
            "indicators": scan_result.get("indicators", []),
        }

    def _adjust_risk(
        self, scan_result: Dict[str, Any], base_risk: str
    ) -> str:
        status_code = scan_result.get("status_code")
        accessible = scan_result.get("accessible", False)
        indicators = scan_result.get("indicators", [])

        if not accessible or status_code == 404:
            return "low"

        if status_code in [401, 403]:
            if base_risk == "critical":
                return "high"
            return "medium"

        if status_code == 200:
            critical_indicators = [
                "contains_password",
                "contains_secret",
                "contains_api_key",
                "contains_token",
                "contains_credential",
            ]

            if any(ind in indicators for ind in critical_indicators):
                return "critical"

            high_indicators = [
                "contains_environment",
                "contains_config",
                "contains_database",
            ]

            if any(ind in indicators for ind in high_indicators):
                if base_risk in ["critical", "high"]:
                    return base_risk
                return "high"

        return base_risk

    def _generate_notes(
        self,
        scan_result: Dict[str, Any],
        endpoint_info: Optional[Dict[str, Any]],
        risk: str,
    ) -> str:
        notes_parts = []

        if endpoint_info and endpoint_info.get("description"):
            notes_parts.append(endpoint_info["description"])

        status_code = scan_result.get("status_code")
        if status_code == 200:
            notes_parts.append("Endpoint accessible sans authentification.")
        elif status_code == 401:
            notes_parts.append("Endpoint protégé par authentification.")
        elif status_code == 403:
            notes_parts.append("Accès refusé (forbidden).")
        elif status_code == 404:
            notes_parts.append("Endpoint non trouvé.")

        indicators = scan_result.get("indicators", [])
        if "json_response" in indicators:
            notes_parts.append("Réponse au format JSON détectée.")
        if "contains_environment" in indicators:
            notes_parts.append("Variables d'environnement potentiellement exposées.")
        if "contains_config" in indicators:
            notes_parts.append("Configuration potentiellement exposée.")

        risk_notes = {
            "critical": "Risque critique : données sensibles potentiellement exposées.",
            "high": "Risque élevé : informations sensibles accessibles.",
            "medium": "Risque moyen : endpoint de debug/monitoring exposé.",
            "low": "Risque faible : endpoint non accessible ou protégé.",
        }

        if risk in risk_notes:
            notes_parts.append(risk_notes[risk])

        return " ".join(notes_parts) if notes_parts else "Endpoint détecté."
