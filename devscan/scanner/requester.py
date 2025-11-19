import asyncio
from typing import Optional, Dict, Any, List
from urllib.parse import urljoin, urlparse

import httpx


class HTTPRequester:

    def __init__(
        self,
        timeout: float = 3.0,
        max_redirects: int = 0,
        verify_ssl: bool = True,
        user_agent: str = "devscan-exposed-endpoints/1.0.0",
    ):
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.verify_ssl = verify_ssl
        self.user_agent = user_agent
        self._client = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=self.timeout,
                follow_redirects=self.max_redirects > 0,
                max_redirects=self.max_redirects,
                verify=self.verify_ssl,
                limits=httpx.Limits(max_keepalive_connections=100, max_connections=200),
            )
        return self._client

    async def close(self):
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def check_endpoint(
        self, base_url: str, path: str, client: Optional[httpx.AsyncClient] = None
    ) -> Dict[str, Any]:
        full_url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))

        result = {
            "path": path,
            "url": full_url,
            "status_code": None,
            "accessible": False,
            "content_type": None,
            "content_length": 0,
            "response_time": 0.0,
            "error": None,
            "indicators": [],
        }

        if client is None:
            client = self._get_client()

        try:
            headers = {
                "User-Agent": self.user_agent,
                "Accept": "*/*",
            }

            start_time = asyncio.get_event_loop().time()

            response = await client.get(full_url, headers=headers)

            end_time = asyncio.get_event_loop().time()
            result["response_time"] = end_time - start_time

            result["status_code"] = response.status_code
            result["content_type"] = response.headers.get(
                "Content-Type", ""
            )
            result["content_length"] = len(response.content)

            if response.status_code in [200, 401, 403]:
                result["accessible"] = True

            if response.status_code == 200:
                content_text = response.text[:5000].lower()
                result["indicators"] = self._detect_indicators(
                    content_text, response.headers
                )

        except httpx.TimeoutException:
            result["error"] = "timeout"
        except httpx.ConnectError:
            result["error"] = "connection_error"
        except httpx.HTTPError as e:
            result["error"] = f"http_error: {str(e)}"
        except Exception as e:
            result["error"] = f"unexpected_error: {str(e)}"

        return result

    def _detect_indicators(
        self, content: str, headers: Dict[str, str]
    ) -> List[str]:
        indicators = []

        if "x-powered-by" in headers:
            indicators.append("x-powered-by-header")
        if "server" in headers:
            indicators.append("server-header")

        sensitive_keywords = [
            "password",
            "secret",
            "api_key",
            "token",
            "credential",
            "environment",
            "config",
            "database",
            "connection",
            "spring.activator",
            "management.endpoint",
            "swagger",
            "openapi",
            "phpmyadmin",
            "adminer",
        ]

        for keyword in sensitive_keywords:
            if keyword in content:
                indicators.append(f"contains_{keyword}")

        if content.strip().startswith(("{", "[")):
            indicators.append("json_response")
        if content.strip().startswith("<"):
            indicators.append("xml_response")

        return indicators

    async def check_multiple_endpoints(
        self, base_url: str, paths: list[str], max_concurrent: int = 50
    ) -> list[Dict[str, Any]]:
        client = self._get_client()
        semaphore = asyncio.Semaphore(max_concurrent)

        async def check_with_semaphore(path: str):
            async with semaphore:
                return await self.check_endpoint(base_url, path, client=client)

        tasks = [check_with_semaphore(path) for path in paths]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        processed_results = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                processed_results.append(
                    {
                        "path": paths[i],
                        "url": urljoin(base_url.rstrip("/") + "/", paths[i].lstrip("/")),
                        "status_code": None,
                        "accessible": False,
                        "error": f"exception: {str(result)}",
                        "indicators": [],
                    }
                )
            else:
                processed_results.append(result)

        return processed_results
