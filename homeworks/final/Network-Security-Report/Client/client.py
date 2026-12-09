import asyncio
import json
import os
from pathlib import Path
from typing import Any, Callable, TypedDict
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from fastmcp import Client
from langgraph.graph import END, START, StateGraph

try:
    from .schema import Sections
except ImportError:
    from schema import Sections


MCP_SERVER_URL = os.getenv("MCP_SERVER_URL", "http://127.0.0.1:9000/mcp")
OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")

llm: "OllamaLLM | None" = None
planner: "OllamaStructuredRunnable | None" = None


class WorkflowState(TypedDict):
    model: str
    sample_count: int
    capture_result: dict[str, Any]
    analysis_result: dict[str, Any]
    captured_data: dict[str, Any]
    sections: Sections
    pdf_result: dict[str, Any]


class OllamaStructuredRunnable:
    def __init__(
        self,
        llm: "OllamaLLM",
        schema: type[Sections],
    ) -> None:
        self.llm = llm
        self.schema = schema

    def invoke(self, prompt: str) -> Sections:
        content = self.llm._chat(prompt, response_format=self.schema.model_json_schema())
        try:
            return self.schema.model_validate_json(content)
        except (json.JSONDecodeError, ValueError) as error:
            raise RuntimeError("Ollama returned invalid structured output.") from error


class OllamaLLM:
    def __init__(self, model: str, host: str = OLLAMA_HOST) -> None:
        self.model = model
        self.host = host.rstrip("/")

    def _chat(
        self,
        prompt: str,
        *,
        response_format: dict[str, Any] | None = None,
    ) -> str:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "stream": False,
            "think": False,
        }
        if response_format is not None:
            payload["format"] = response_format

        request = Request(
            f"{self.host}/api/chat",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, timeout=300) as response:
                result = json.load(response)
        except HTTPError as error:
            details = error.read().decode("utf-8", errors="replace")
            raise RuntimeError(
                f"Ollama request failed with HTTP {error.code}: {details}"
            ) from error
        except URLError as error:
            raise RuntimeError(f"Ollama request failed: {error.reason}") from error

        if not isinstance(result, dict):
            raise RuntimeError("Ollama returned an invalid JSON response.")

        try:
            content = result["message"]["content"]
        except (KeyError, TypeError) as error:
            raise RuntimeError("Ollama response did not contain message content.") from error

        if not isinstance(content, str):
            raise RuntimeError("Ollama message content was not a string.")
        return content

    def invoke(self, prompt: str) -> str:
        return self._chat(prompt)

    def with_structured_output(
        self,
        schema: type[Sections],
    ) -> OllamaStructuredRunnable:
        return OllamaStructuredRunnable(self, schema)


def _tool_result(result: Any) -> dict[str, Any]:
    if isinstance(result, dict):
        return result
    structured_content = getattr(result, "structured_content", None)
    if isinstance(structured_content, dict):
        return structured_content
    raise RuntimeError("MCP tool returned no structured JSON result.")


def _compact_virustotal_evidence(reports: list[Any]) -> list[dict[str, Any]]:
    compact_reports = []
    for report in reports:
        if not isinstance(report, dict):
            compact_reports.append({"raw_response": report})
            continue

        data = report.get("data")
        if not isinstance(data, dict):
            compact_reports.append({"raw_response": report})
            continue

        attributes = data.get("attributes")
        if not isinstance(attributes, dict):
            attributes = {}

        stats = attributes.get("last_analysis_stats")
        if not isinstance(stats, dict):
            stats = {}

        compact_reports.append(
            {
                "ip": data.get("id"),
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
            }
        )
    return compact_reports


async def capture_ips(state: WorkflowState) -> dict[str, Any]:
    async with Client(MCP_SERVER_URL) as client:
        result = await client.call_tool(
            "collect_ips",
            {"sample_count": state["sample_count"]},
        )
    return {"capture_result": _tool_result(result)}


async def run_analysis_tools(state: WorkflowState) -> dict[str, Any]:
    async with Client(MCP_SERVER_URL) as client:
        analysis_task = client.call_tool("virustotal_analysis")
        data_task = client.call_tool("read_data")
        analysis_result, captured_data = await asyncio.gather(
            analysis_task,
            data_task,
        )

    return {
        "analysis_result": _tool_result(analysis_result),
        "captured_data": _tool_result(captured_data),
    }


async def synthesize_report(state: WorkflowState) -> dict[str, Any]:
    if planner is None:
        raise RuntimeError("The Ollama structured-output planner is not initialized.")

    evidence = {
        "virustotal_analysis": _compact_virustotal_evidence(
            state["analysis_result"].get("responses", [])
        ),
    }
    prompt = (
        "You are a network security analyst. Use only the provided VirusTotal "
        "evidence to identify suspicious IP addresses and explain each finding. "
        "Do not infer a verdict when evidence is absent. Return one section per "
        "suspicious IP. If no IP is supported by the evidence, return an empty "
        "sections list.\n\n"
        f"EVIDENCE:\n{json.dumps(evidence, indent=2)}"
    )
    sections = await asyncio.to_thread(planner.invoke, prompt)
    return {"sections": sections}


async def generate_pdf(state: WorkflowState) -> dict[str, Any]:
    suspicious_ips = [section.IP for section in state["sections"].sections]
    overall_assessment = "\n\n".join(
        f"{section.IP}: {section.analysis}"
        for section in state["sections"].sections
    ) or "No suspicious IP addresses were supported by the available evidence."

    async with Client(MCP_SERVER_URL) as client:
        result = await client.call_tool(
            "generate_pdf",
            {
                "suspicious_ips": suspicious_ips,
                "overall_assessment": overall_assessment,
            },
        )
    return {"pdf_result": _tool_result(result)}


def build_orchestrator() -> Callable[..., Any]:
    builder = StateGraph(WorkflowState)
    builder.add_node("capture_ips", capture_ips)
    builder.add_node("run_analysis_tools", run_analysis_tools)
    builder.add_node("synthesize_report", synthesize_report)
    builder.add_node("generate_pdf", generate_pdf)

    builder.add_edge(START, "capture_ips")
    builder.add_edge("capture_ips", "run_analysis_tools")
    builder.add_edge("run_analysis_tools", "synthesize_report")
    builder.add_edge("synthesize_report", "generate_pdf")
    builder.add_edge("generate_pdf", END)
    return builder.compile()


def _prompt_model() -> str:
    model = input("Which Ollama model should I use? ").strip()
    if not model:
        raise ValueError("An Ollama model name is required.")
    return model


def _prompt_sample_count() -> int:
    raw_count = input("How many packet samples should I capture? ").strip()
    try:
        sample_count = int(raw_count)
    except ValueError as error:
        raise ValueError("The sample count must be an integer greater than 100.") from error
    if sample_count <= 100:
        raise ValueError("The sample count must be greater than 100.")
    return sample_count


async def main() -> None:
    model = _prompt_model()
    sample_count = _prompt_sample_count()

    global llm, planner
    llm = OllamaLLM(model)
    planner = llm.with_structured_output(Sections)

    orchestrator = build_orchestrator()
    result = await orchestrator.ainvoke(
        {
            "model": model,
            "sample_count": sample_count,
        }
    )

    print(json.dumps(result["pdf_result"], indent=2))


if __name__ == "__main__":
    asyncio.run(main())