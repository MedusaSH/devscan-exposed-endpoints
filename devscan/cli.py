import asyncio
import os
import sys
import time
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import click
from rich.console import Console
from rich.table import Table
from rich.progress import (
    Progress,
    SpinnerColumn,
    TextColumn,
    BarColumn,
    TaskProgressColumn,
)

from devscan import __version__
from devscan.scanner import (
    HTTPRequester,
    EndpointLoader,
    RiskClassifier,
    ReportGenerator,
)

console = Console(no_color=True)
console_colored = Console()

COLOR_RESET = "\033[0m"


def get_gradient_color(index: int, total: int) -> str:
    violet = (147, 112, 219)
    blue = (173, 216, 230)
    ratio = index / max(total - 1, 1)
    r = int(violet[0] + (blue[0] - violet[0]) * ratio)
    g = int(violet[1] + (blue[1] - violet[1]) * ratio)
    b = int(violet[2] + (blue[2] - violet[2]) * ratio)
    return f"\033[38;2;{r};{g};{b}m"


def typewriter_print(text: str, delay: float = 0.01):
    total_chars = len(text)
    for i, char in enumerate(text):
        color = get_gradient_color(i, total_chars)
        sys.stdout.write(color)
        sys.stdout.write(char)
        sys.stdout.flush()
        time.sleep(delay)
    sys.stdout.write(COLOR_RESET)
    sys.stdout.write('\n')
    sys.stdout.flush()


def print_with_gradient(text: str):
    total_chars = len(text)
    for i, char in enumerate(text):
        color = get_gradient_color(i, total_chars)
        sys.stdout.write(color)
        sys.stdout.write(char)
    sys.stdout.write(COLOR_RESET)
    sys.stdout.write('\n')
    sys.stdout.flush()


def validate_url(ctx, param, value):
    if value:
        try:
            result = urlparse(value)
            if not all([result.scheme, result.netloc]):
                raise click.BadParameter(
                    "URL invalide. Format attendu: https://example.com"
                )
            if result.scheme not in ["http", "https"]:
                raise click.BadParameter(
                    "Le schéma doit être http ou https"
                )
            return value
        except Exception as e:
            raise click.BadParameter(f"URL invalide: {str(e)}")
    return value


@click.group()
@click.version_option(version=__version__, prog_name="devscan")
def main():
    pass


@main.command()
@click.argument("url", callback=validate_url)
@click.option(
    "--json-output",
    "-o",
    type=click.Path(),
    help="Chemin du fichier JSON de sortie",
)
@click.option(
    "--timeout",
    default=3.0,
    type=float,
    help="Timeout en secondes pour chaque requête (défaut: 3.0)",
)
@click.option(
    "--max-concurrent",
    default=50,
    type=int,
    help="Nombre maximum de requêtes simultanées (défaut: 50)",
)
@click.option(
    "--endpoints-file",
    type=click.Path(exists=True),
    help="Chemin vers un fichier YAML d'endpoints personnalisé",
)
@click.option(
    "--no-ssl-verify",
    is_flag=True,
    help="Désactiver la vérification SSL (non recommandé)",
)
@click.option(
    "--quiet",
    "-q",
    is_flag=True,
    help="Mode silencieux (affiche uniquement les résultats)",
)
def scan(
    url: str,
    json_output: Optional[str],
    timeout: float,
    max_concurrent: int,
    endpoints_file: Optional[str],
    no_ssl_verify: bool,
    quiet: bool,
):
    try:
        loader = EndpointLoader(endpoints_file)
        endpoints = loader.load()
        if not quiet:
            typewriter_print(f"✓ {len(endpoints)} endpoints chargés")
    except Exception as e:
        typewriter_print(f"✗ Erreur: {e}")
        sys.exit(1)

    if not quiet:
        lines_to_clear = 1
        for _ in range(lines_to_clear):
            sys.stdout.write("\033[A")
            sys.stdout.write("\033[K")
        sys.stdout.flush()
        typewriter_print("© DevScan 2025 ~ @medusashz")

    requester = HTTPRequester(
        timeout=timeout,
        max_redirects=0,
        verify_ssl=not no_ssl_verify,
    )
    classifier = RiskClassifier()
    report_generator = ReportGenerator()

    paths = loader.get_all_paths()

    if not quiet:
        with Progress(
            SpinnerColumn("dots", style="cyan"),
            TextColumn("{task.description}"),
            BarColumn(bar_width=40, style="cyan"),
            TaskProgressColumn(),
            console=console_colored,
            transient=True,
        ) as progress:
            task = progress.add_task(
                f"Scan rapide... {len(paths)} endpoints",
                total=len(paths)
            )

            async def scan_with_progress():
                start_time = time.time()
                min_duration = 3.0
                semaphore = asyncio.Semaphore(max_concurrent)
                results = []

                client = requester._get_client()
                
                async def update_progress_slowly():
                    total_paths = len(paths)
                    update_interval = min_duration / total_paths
                    for i in range(total_paths):
                        await asyncio.sleep(update_interval)
                        progress.update(task, completed=i + 1)
                
                async def run_scan():
                    async def check_endpoint(path: str):
                        async with semaphore:
                            return await requester.check_endpoint(url, path, client=client)
                    
                    return await asyncio.gather(*[check_endpoint(path) for path in paths], return_exceptions=True)
                
                try:
                    scan_task = asyncio.create_task(run_scan())
                    progress_task = asyncio.create_task(update_progress_slowly())
                    results = await scan_task
                    await progress_task
                    processed_results = []
                    for i, result in enumerate(results):
                        if isinstance(result, Exception):
                            from urllib.parse import urljoin
                            processed_results.append({
                                "path": paths[i],
                                "url": urljoin(url.rstrip("/") + "/", paths[i].lstrip("/")),
                                "status_code": None,
                                "accessible": False,
                                "error": f"exception: {str(result)}",
                                "indicators": [],
                            })
                        else:
                            processed_results.append(result)

                    elapsed_time = time.time() - start_time
                    if elapsed_time < min_duration:
                        remaining_time = min_duration - elapsed_time
                        await asyncio.sleep(remaining_time)

                    return processed_results
                finally:
                    await requester.close()

            scan_results = asyncio.run(scan_with_progress())
    else:
        async def scan_quiet():
            start_time = time.time()
            try:
                results = await requester.check_multiple_endpoints(url, paths, max_concurrent=max_concurrent)
                elapsed_time = time.time() - start_time
                min_duration = 3.0
                if elapsed_time < min_duration:
                    remaining_time = min_duration - elapsed_time
                    await asyncio.sleep(remaining_time)
                return results
            finally:
                await requester.close()
        
        scan_results = asyncio.run(scan_quiet())

    detected_endpoints = []
    for result in scan_results:
        endpoint_info = loader.get_endpoint_info(result["path"])
        classification = classifier.classify(result, endpoint_info)

        detected_endpoint = {
            **result,
            **classification,
        }
        detected_endpoints.append(detected_endpoint)

    report = report_generator.generate(
        target=url,
        detected_endpoints=detected_endpoints,
        scan_metadata={
            "timeout": timeout,
            "max_concurrent": max_concurrent,
            "endpoints_scanned": len(paths),
            "ssl_verify": not no_ssl_verify,
        },
    )

    if not quiet:
        _display_results(report)
    else:
        console.print(report_generator.to_json_string(report))

    if json_output:
        try:
            report_generator.save_to_file(report, json_output)
            if not quiet:
                typewriter_print(f"✓ Rapport sauvegardé: {json_output}")
        except Exception as e:
            typewriter_print(f"✗ Erreur: {e}")
            sys.exit(1)

    summary = report["summary"]
    if summary["critical"] > 0 or summary["high"] > 0:
        sys.exit(1)
    sys.exit(0)


@main.command()
@click.option(
    "--risk",
    type=click.Choice(["critical", "high", "medium", "low"], case_sensitive=False),
    help="Filtrer par niveau de risque",
)
@click.option(
    "--category",
    help="Filtrer par catégorie",
)
@click.option(
    "--endpoints-file",
    type=click.Path(exists=True),
    help="Chemin vers un fichier YAML d'endpoints personnalisé",
)
def list_endpoints(risk: Optional[str], category: Optional[str], endpoints_file: Optional[str]):
    try:
        loader = EndpointLoader(endpoints_file)
        endpoints = loader.load()

        if risk:
            endpoints = loader.get_by_risk(risk)
        if category:
            endpoints = [
                ep for ep in endpoints if ep.get("category", "").lower() == category.lower()
            ]

        table = Table(
            title="Endpoints disponibles",
            show_lines=False,
            box=None,
        )
        table.add_column("Chemin", width=35)
        table.add_column("Risque", width=10)
        table.add_column("Categorie", width=15)
        table.add_column("Description", max_width=40, overflow="fold")

        for endpoint in endpoints:
            risk_level = endpoint.get("risk", "unknown")

            table.add_row(
                endpoint.get("path", ""),
                risk_level.upper(),
                endpoint.get("category", ""),
                endpoint.get("description", ""),
            )

        console.print(table)
        typewriter_print(f"\nTotal: {len(endpoints)} endpoints")

    except Exception as e:
        typewriter_print(f"✗ Erreur: {e}")
        sys.exit(1)


def _display_results(report: dict):
    detected = report["detected_endpoints"]

    seen_paths = {}
    unique_detected = []
    for endpoint in detected:
        path = endpoint.get("path", "")
        if path not in seen_paths:
            seen_paths[path] = endpoint
            unique_detected.append(endpoint)
        else:
            existing_risk = seen_paths[path].get("risk", "low")
            new_risk = endpoint.get("risk", "low")
            risk_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
            if risk_order.get(new_risk, 0) > risk_order.get(existing_risk, 0):
                seen_paths[path] = endpoint
                unique_detected = [ep for ep in unique_detected if ep.get("path") != path]
                unique_detected.append(endpoint)

    risk_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    unique_detected.sort(key=lambda x: risk_order.get(x.get("risk", "low"), 0), reverse=True)

    summary = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }
    for endpoint in unique_detected:
        risk = endpoint.get("risk", "low").lower()
        if risk in summary:
            summary[risk] += 1

    summary_items = []
    for risk_level in ["critical", "high", "medium", "low"]:
        count = summary.get(risk_level, 0)
        if count > 0:
            summary_items.append(f"{risk_level.upper()}: {count}")
    
    if summary_items:
        typewriter_print(" ".join(summary_items))

    if unique_detected:
        typewriter_print(f"\nEndpoints detectes ({len(unique_detected)}):")

        for index, endpoint in enumerate(unique_detected):
            url = endpoint.get("url", "")
            status = endpoint.get("status_code", "N/A")
            risk = endpoint.get("risk", "unknown")

            status_display = str(status)
            line = f"{risk.upper()} {status_display} {url}"

            if index < 7:
                typewriter_print(line)
            else:
                print_with_gradient(line)
    else:
        typewriter_print("\nAucun endpoint expose detecte.")


if __name__ == "__main__":
    main()

