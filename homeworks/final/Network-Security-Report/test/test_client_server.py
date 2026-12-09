import asyncio
import subprocess
import sys
import time
import unittest
from pathlib import Path

from fastmcp import Client

from Client.schema import Section, Sections


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SERVER_SCRIPT = PROJECT_ROOT / "Server" / "mcp-server.py"
MCP_URL = "http://127.0.0.1:9000/mcp"
REPORT_PATH = PROJECT_ROOT / "Server" / "virustotal" / "virustotal_analysis.json"


class ClientServerTests(unittest.TestCase):
    def test_structured_output_schema(self) -> None:
        sections = Sections(
            sections=[
                Section(IP="192.0.2.10", analysis="VirusTotal reported suspicious activity.")
            ]
        )

        self.assertEqual(sections.sections[0].IP, "192.0.2.10")
        self.assertEqual(
            Sections.model_validate_json(sections.model_dump_json()),
            sections,
        )

    def test_mcp_http_json_communication(self) -> None:
        report_existed = REPORT_PATH.exists()
        original_report = REPORT_PATH.read_bytes() if report_existed else None
        process = subprocess.Popen(
            [sys.executable, str(SERVER_SCRIPT)],
            cwd=PROJECT_ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        try:
            async def list_tools() -> list[str]:
                async with Client(MCP_URL) as client:
                    tools = await client.list_tools()
                return [tool.name for tool in tools]

            deadline = time.monotonic() + 15
            tools = []
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    stdout, stderr = process.communicate()
                    self.fail(f"MCP server exited early.\n{stdout}\n{stderr}")
                try:
                    tools = asyncio.run(list_tools())
                    break
                except Exception:
                    time.sleep(0.25)

            self.assertEqual(
                set(tools),
                {
                    "collect_ips",
                    "read_data",
                    "virustotal_analysis",
                    "generate_pdf",
                },
            )
            self.assertFalse((PROJECT_ROOT / "report.pdf").exists())
            self.assertFalse((PROJECT_ROOT / "ip-data").exists())
        finally:
            process.terminate()
            process.wait(timeout=10)
            if report_existed:
                REPORT_PATH.write_bytes(original_report or b"")
            else:
                REPORT_PATH.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
