import json
from datetime import datetime
from typing import Dict, Any, List, Optional
from pathlib import Path


class ReportGenerator:

    def __init__(self):
        pass

    def generate(
        self,
        target: str,
        detected_endpoints: List[Dict[str, Any]],
        scan_metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        filtered_endpoints = [
            ep for ep in detected_endpoints if ep.get("accessible", False) or ep.get("status_code") in [401, 403]
        ]

        summary = self._calculate_summary(filtered_endpoints)

        report = {
            "target": target,
            "scan_timestamp": datetime.utcnow().isoformat() + "Z",
            "detected_endpoints": [
                {
                    "path": ep.get("path", ""),
                    "url": ep.get("url", ""),
                    "status_code": ep.get("status_code"),
                    "risk": ep.get("risk", "unknown"),
                    "risk_score": ep.get("risk_score", 0),
                    "notes": ep.get("notes", ""),
                    "indicators": ep.get("indicators", []),
                    "response_time": ep.get("response_time", 0.0),
                    "content_type": ep.get("content_type"),
                    "content_length": ep.get("content_length", 0),
                }
                for ep in filtered_endpoints
            ],
            "summary": summary,
        }

        if scan_metadata:
            report["metadata"] = scan_metadata

        return report

    def _calculate_summary(
        self, detected_endpoints: List[Dict[str, Any]]
    ) -> Dict[str, int]:
        summary = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "total": len(detected_endpoints),
        }

        for endpoint in detected_endpoints:
            risk = endpoint.get("risk", "low").lower()
            if risk in summary:
                summary[risk] += 1

        return summary

    def save_to_file(
        self, report: Dict[str, Any], output_path: str
    ) -> None:
        output_file = Path(output_path)
        output_file.parent.mkdir(parents=True, exist_ok=True)

        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

    def to_json_string(self, report: Dict[str, Any]) -> str:
        return json.dumps(report, indent=2, ensure_ascii=False)
