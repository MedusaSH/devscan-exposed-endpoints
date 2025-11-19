import os
from pathlib import Path
from typing import List, Dict, Any, Optional
import yaml


class EndpointLoader:

    def __init__(self, endpoints_file: Optional[str] = None):
        if endpoints_file is None:
            package_dir = Path(__file__).parent.parent
            endpoints_file = package_dir / "data" / "endpoints.yaml"

        self.endpoints_file = Path(endpoints_file)
        self._endpoints: List[Dict[str, Any]] = []

    def load(self) -> List[Dict[str, Any]]:
        if not self.endpoints_file.exists():
            raise FileNotFoundError(
                f"Fichier d'endpoints introuvable: {self.endpoints_file}"
            )

        with open(self.endpoints_file, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        if not isinstance(data, list):
            raise ValueError(
                "Le fichier YAML doit contenir une liste d'endpoints"
            )

        self._endpoints = data
        return self._endpoints

    def get_all_paths(self) -> List[str]:
        if not self._endpoints:
            self.load()

        return [endpoint["path"] for endpoint in self._endpoints]

    def get_by_risk(self, risk_level: str) -> List[Dict[str, Any]]:
        if not self._endpoints:
            self.load()

        return [
            endpoint
            for endpoint in self._endpoints
            if endpoint.get("risk", "").lower() == risk_level.lower()
        ]

    def get_by_category(self, category: str) -> List[Dict[str, Any]]:
        if not self._endpoints:
            self.load()

        return [
            endpoint
            for endpoint in self._endpoints
            if endpoint.get("category", "").lower() == category.lower()
        ]

    def get_endpoint_info(self, path: str) -> Optional[Dict[str, Any]]:
        if not self._endpoints:
            self.load()

        for endpoint in self._endpoints:
            if endpoint.get("path") == path:
                return endpoint

        return None

    @property
    def count(self) -> int:
        if not self._endpoints:
            self.load()
        return len(self._endpoints)
