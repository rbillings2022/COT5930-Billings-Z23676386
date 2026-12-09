import ipaddress
import json
import os
import threading
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from fastmcp import FastMCP
from library import IPsniffer, PDFgen


HOST = "127.0.0.1"
PORT = 9000

SERVER_DIRECTORY = Path(__file__).resolve().parent
LIBRARY_DIRECTORY = SERVER_DIRECTORY / "library"
IP_DATA_DIRECTORY = SERVER_DIRECTORY / "ip-data"
VIRUSTOTAL_DIRECTORY = SERVER_DIRECTORY / "virustotal"
PDF_REPORT_DIRECTORY = SERVER_DIRECTORY / "pdf-report"
SKILL_PATH = SERVER_DIRECTORY / "skills" / "skill.md"
IP_LIST_PATH = IP_DATA_DIRECTORY / "ip-list.json"
VIRUSTOTAL_REPORT_PATH = VIRUSTOTAL_DIRECTORY / "virustotal_analysis.json"
VIRUSTOTAL_KEY_PATH = LIBRARY_DIRECTORY / "virustotal.txt"
VIRUSTOTAL_API_URL = "https://www.virustotal.com/api/v3/ip_addresses/"
PDF_REPORT_PATH = PDF_REPORT_DIRECTORY / "report.pdf"
FILE_LOCK = threading.Lock()

IPsniffer.FILE_PATH = str(IP_LIST_PATH)
SKILL_INSTRUCTIONS = SKILL_PATH.read_text(encoding="utf-8")

mcp = FastMCP(
    name="IP-Threat-Intelligence",
    instructions=SKILL_INSTRUCTIONS,
)


def _read_json_list(path: Path) -> list:
    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)
    if not isinstance(data, list):
        raise ValueError(f"Expected a JSON list in {path}.")
    return data


def _write_json_list(path: Path, data: list) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_suffix(path.suffix + ".tmp")
    with temporary_path.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=2)
    os.replace(temporary_path, path)


if not VIRUSTOTAL_REPORT_PATH.exists():
    _write_json_list(VIRUSTOTAL_REPORT_PATH, [])


def _get_virustotal_api_key() -> str:
    if not VIRUSTOTAL_KEY_PATH.is_file():
        raise FileNotFoundError(
            f"VirusTotal API key file was not found: {VIRUSTOTAL_KEY_PATH}"
        )

    contents = VIRUSTOTAL_KEY_PATH.read_text(encoding="utf-8")
    for line in contents.splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        for separator in ("=", ":"):
            label, separator_found, key = value.partition(separator)
            if separator_found and label.strip().lower() in {
                "api_key",
                "virustotal_api_key",
                "virustotal api key",
            }:
                value = key.strip()
                break
        if value:
            return value

    raise ValueError("VirusTotal API key file is empty.")


def _extract_ip_addresses(ip_records: list) -> list[str]:
    addresses = []
    seen = set()
    for index, record in enumerate(ip_records):
        if isinstance(record, str):
            address = record
        elif isinstance(record, dict):
            address = record.get("IP") or record.get("IPv6")
        else:
            address = None

        if not isinstance(address, str):
            raise ValueError(f"IP record at index {index} has no address.")

        try:
            normalized_address = str(ipaddress.ip_address(address))
        except ValueError as error:
            raise ValueError(f"Invalid IP address in record at index {index}.") from error

        if normalized_address not in seen:
            seen.add(normalized_address)
            addresses.append(normalized_address)
    return addresses


def _request_virustotal_report(address: str, api_key: str) -> dict:
    request = Request(
        VIRUSTOTAL_API_URL + quote(address, safe=""),
        headers={"x-apikey": api_key, "accept": "application/json"},
    )
    try:
        with urlopen(request, timeout=30) as response:
            result = json.load(response)
    except HTTPError as error:
        raise RuntimeError(
            f"VirusTotal request for {address} failed with HTTP {error.code}."
        ) from error
    except URLError as error:
        raise RuntimeError(
            f"VirusTotal request for {address} failed: {error.reason}"
        ) from error

    if not isinstance(result, dict):
        raise ValueError(f"VirusTotal returned an invalid response for {address}.")
    return result


@mcp.tool()
def collect_ips(sample_count: int) -> dict:
    """Capture and save more than 100 packet destination IP addresses."""
    if (
        not isinstance(sample_count, int)
        or isinstance(sample_count, bool)
        or sample_count <= 100
    ):
        raise ValueError("sample_count must be greater than 100.")

    IP_LIST_PATH.parent.mkdir(parents=True, exist_ok=True)
    with FILE_LOCK:
        IPsniffer.DATA.clear()
        _write_json_list(IP_LIST_PATH, [])
        original_monitor = IPsniffer.IP_monitor

        def monitor_ip_packets(packet) -> None:
            if packet.haslayer(IPsniffer.IP) or packet.haslayer(IPsniffer.IPv6):
                original_monitor(packet)

        try:
            IPsniffer.IP_monitor = monitor_ip_packets
            IPsniffer.sniffer(sample_count)
        finally:
            IPsniffer.IP_monitor = original_monitor

        return {
            "sample_count": sample_count,
            "ip_count": len(IPsniffer.DATA),
            "ip_file": str(IP_LIST_PATH),
        }


@mcp.tool()
def read_data() -> dict:
    """Read captured IP addresses and the saved VirusTotal analysis responses."""
    with FILE_LOCK:
        ip_records = _read_json_list(IP_LIST_PATH)
        analysis = _read_json_list(VIRUSTOTAL_REPORT_PATH)
    return {"ips": ip_records, "virustotal_analysis": analysis}


@mcp.tool()
def virustotal_analysis() -> dict:
    """Analyze each unique captured IP and refresh the VirusTotal JSON report."""
    with FILE_LOCK:
        ip_records = _read_json_list(IP_LIST_PATH)
        addresses = _extract_ip_addresses(ip_records)
        _write_json_list(VIRUSTOTAL_REPORT_PATH, [])

    api_key = _get_virustotal_api_key()
    reports = []
    for address in addresses:
        report = _request_virustotal_report(address, api_key)
        reports.append(report)
        with FILE_LOCK:
            _write_json_list(VIRUSTOTAL_REPORT_PATH, reports)

    return {
        "analyzed_count": len(reports),
        "report_file": str(VIRUSTOTAL_REPORT_PATH),
        "responses": reports,
    }


@mcp.tool()
def generate_pdf(suspicious_ips: list[str], overall_assessment: str) -> dict:
    """Generate a PDF report for suspicious IPs and the overall assessment."""
    if not isinstance(suspicious_ips, list) or not all(
        isinstance(address, str) for address in suspicious_ips
    ):
        raise ValueError("suspicious_ips must be a list of strings.")
    if not isinstance(overall_assessment, str):
        raise ValueError("overall_assessment must be a string.")

    PDF_REPORT_DIRECTORY.mkdir(parents=True, exist_ok=True)
    PDFgen.pdf_maker(suspicious_ips, overall_assessment, PDF_REPORT_PATH)
    return {"pdf_file": str(PDF_REPORT_PATH)}


if __name__ == "__main__":
    mcp.run(transport="http", host=HOST, port=PORT)
