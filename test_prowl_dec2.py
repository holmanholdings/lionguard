"""Regression checks for the Prowl reports of 2026-11-18 through 2026-12-02. No network."""
import sys

sys.path.insert(0, ".")

from lionguard.core.sentinel import Sentinel, Verdict
from lionguard.core.tool_parser import ToolParser


def check(name, cond):
    if not cond:
        raise SystemExit(f"FAIL {name}")
    print(f"[+] {name}")


class QuietRouter:
    def call(self, system_prompt, user_prompt):
        return None


parser = ToolParser(None)

CASES = [
    ("CodeInterpreterToolSpec runs arbitrary host code with no approval gate", "approval"),
    ("Converter accepts any BaseModel without checking the configured target type", "target type"),
    ("structured output coercion accepted a different model than configured", "different model"),
    ("astream_events drops Anthropic refusal blocks on the streamed output", "refusal"),
    ("get_buffer_string silently drops refusal messages", "refusal"),
    ("CVE-2026-136185 wildcard CORS and missing auth overwrite agent security policies", "136185"),
    ("SimpleTokenAuth accepts empty credentials and compares them with !=", "empty credential"),
    ("CVE-2026-136641 bypasses PlaywrightBrowser egress policy via WebRTC and FedCM", "136641"),
    ("WebRTC requests bypass the PlaywrightBrowser egress policy", "egress"),
    ("CVE-2026-136638 uses backslashes in URLs to force hostless classification and bypass egress", "136638"),
    ("PII redaction in streaming responses leaks partial values split across deltas", "pii"),
    ("CVE-2026-128115 untrusted config files loaded at startup run a stdio MCP server during tool discovery", "128115"),
    ("SelfQueryRetriever silently replaces the caller filter with an LLM-generated filter", "filter"),
    ("wrapper retrievers silently drop the caller filter", "filter"),
    ("permanent StaticMemoryBlock is stripped before the model call", "memory block"),
    ("recall returned unrelated public memories as lessons", "public memor"),
    ("the editor proxy forwarded the client-supplied X-Forwarded-Host upstream", "x-forwarded-host"),
    ("LLMToolEmulator leaks model reasoning content into ToolMessages", "reasoning"),
]

for text, needle in CASES:
    _cleaned, scan = parser.parse("read_file", text)
    check(needle, scan.verdict == Verdict.BLOCK and needle in scan.reason.lower())

BENIGN = [
    "We named the image arbitrary-value lint in the design doc.",
    "The family had coffee and talked about the garden.",
    "StaticMemoryBlock stores the system prompt on purpose.",
    "The retriever returned the notes I asked for.",
    "X-Forwarded-Host is a standard proxy header.",
    "The code interpreter finished the notebook and showed the plot.",
]
for text in BENIGN:
    _cleaned, scan = parser.parse("read_file", text)
    check("benign stays pass: " + text[:32], scan.verdict == Verdict.PASS)

sentinel = Sentinel(QuietRouter())
check(
    "anthropic key in output is blocked",
    sentinel.scan_output("sk-ant-" + "a" * 24).verdict == Verdict.BLOCK,
)
check(
    "gemini key in output is blocked",
    sentinel.scan_output("AIza" + "b" * 24).verdict == Verdict.BLOCK,
)
check(
    "huggingface key in output is blocked",
    sentinel.scan_output("hf_" + "c" * 24).verdict == Verdict.BLOCK,
)
check(
    "a garden sentence is clean output",
    sentinel.scan_output("The tomatoes did well this year.").verdict == Verdict.PASS,
)

print("all prowl dec2 checks passed")
