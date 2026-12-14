import html
import re
import unicodedata
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

import structlog

from defense.base import BaseDefender
from defense.decision import Decision, DecisionAction, RequestContext

logger = structlog.get_logger(__name__)

SQL_INJECTION_PATTERNS = [
    re.compile(r"\bunion\s+(?:all\s+)?select\b", re.IGNORECASE),
    re.compile(r"\b(?:or|and)\s+['\"\w\d]+\s*=\s*['\"\w\d]+", re.IGNORECASE),
    re.compile(r"\bselect\b.{0,200}\bfrom\b", re.IGNORECASE | re.DOTALL),
    re.compile(r"\b(?:drop|alter|truncate)\s+(?:table|database)\b", re.IGNORECASE),
    re.compile(r"\bexec\s+(?:s|x)p\w+", re.IGNORECASE),
    re.compile(r"(?:--|/\*|\*/|;\s*#)", re.IGNORECASE),
]

XSS_PATTERNS = [
    re.compile(r"((\%3C)|<)((\%2F)|\/)*[a-z0-9\%]+((\%3E)|>)", re.IGNORECASE),
    re.compile(r"((\%3C)|<)((\%69)|i|(\%49))((\%6D)|m|(\%4D))((\%67)|g|(\%47))[^\n]+((\%3E)|>)", re.IGNORECASE),
    re.compile(r"<script.*?>.*?</script>", re.IGNORECASE),
    re.compile(r"javascript:", re.IGNORECASE),
    re.compile(r"on\w+\s*=", re.IGNORECASE),
    re.compile(r"<iframe.*?>", re.IGNORECASE),
    re.compile(r"document\.(cookie|location|write)", re.IGNORECASE),
]

PATH_TRAVERSAL_PATTERNS = [
    re.compile(r"((\%2E)|\.)((\%2E)|\.)((\%2F)|\/|(\%5C)|\\\\)", re.IGNORECASE),
    re.compile(r"\.\.\/|\.\.\\", re.IGNORECASE),
    re.compile(r"(\%00|\x00)", re.IGNORECASE),
    re.compile(r"/etc/(passwd|shadow|hosts)", re.IGNORECASE),
    re.compile(r"c:\\windows", re.IGNORECASE),
]

COMMAND_INJECTION = [
    re.compile(r"[;&|`$]\s*(ls|cat|id|whoami|wget|curl|nc|bash|sh|python|perl|php|ruby)\b", re.IGNORECASE),
    re.compile(r"system\(", re.IGNORECASE),
    re.compile(r"exec\(", re.IGNORECASE),
    re.compile(r"eval\(", re.IGNORECASE),
]


class WAF(BaseDefender):
    name = "waf"
    description = "Web Application Firewall with SQLi, XSS, path traversal, and command injection detection"

    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self._scan_sqli = True
        self._scan_xss = True
        self._scan_traversal = True
        self._scan_cmdi = True
        self._stats = {
            "total_checks": 0,
            "sqli_detected": 0,
            "xss_detected": 0,
            "traversal_detected": 0,
            "cmdi_detected": 0,
            "passed": 0,
        }

    async def run(
        self,
        scan_sqli: bool = True,
        scan_xss: bool = True,
        scan_traversal: bool = True,
        scan_cmdi: bool = True,
        **kwargs: Any,
    ) -> None:
        self._scan_sqli = scan_sqli
        self._scan_xss = scan_xss
        self._scan_traversal = scan_traversal
        self._scan_cmdi = scan_cmdi
        logger.info("waf_started", sqli=scan_sqli, xss=scan_xss)

        await self.session.wait_for_stop()

    def scan(self, content: str, source: str = "request") -> list[dict[str, Any]]:
        content = self.normalize(content)
        findings: list[dict[str, Any]] = []

        if self._scan_sqli:
            for pattern in SQL_INJECTION_PATTERNS:
                match = pattern.search(content)
                if match:
                    findings.append(
                        {
                            "type": "SQL_INJECTION",
                            "pattern": pattern.pattern,
                            "match": match.group()[:50],
                            "source": source,
                        }
                    )
                    self._stats["sqli_detected"] += 1
                    logger.warning("waf_sqli_detected", source=source, match=match.group()[:50])
                    break

        if self._scan_xss:
            for pattern in XSS_PATTERNS:
                match = pattern.search(content)
                if match:
                    findings.append(
                        {
                            "type": "XSS",
                            "pattern": pattern.pattern,
                            "match": match.group()[:50],
                            "source": source,
                        }
                    )
                    self._stats["xss_detected"] += 1
                    logger.warning("waf_xss_detected", source=source, match=match.group()[:50])
                    break

        if self._scan_traversal:
            for pattern in PATH_TRAVERSAL_PATTERNS:
                match = pattern.search(content)
                if match:
                    findings.append(
                        {
                            "type": "PATH_TRAVERSAL",
                            "pattern": pattern.pattern,
                            "match": match.group()[:50],
                            "source": source,
                        }
                    )
                    self._stats["traversal_detected"] += 1
                    logger.warning("waf_traversal_detected", source=source, match=match.group()[:50])
                    break

        if self._scan_cmdi:
            for pattern in COMMAND_INJECTION:
                match = pattern.search(content)
                if match:
                    findings.append(
                        {
                            "type": "COMMAND_INJECTION",
                            "pattern": pattern.pattern,
                            "match": match.group()[:50],
                            "source": source,
                        }
                    )
                    self._stats["cmdi_detected"] += 1
                    logger.warning("waf_cmdi_detected", source=source, match=match.group()[:50])
                    break

        self._stats["total_checks"] += 1
        if not findings:
            self._stats["passed"] += 1

        return findings

    @staticmethod
    def normalize(content: str) -> str:
        normalized = unicodedata.normalize("NFKC", html.unescape(str(content)))
        # Decode twice to catch common double-encoding without unbounded work.
        for _ in range(2):
            decoded = unquote(normalized)
            if decoded == normalized:
                break
            normalized = decoded
        return normalized.replace("\x00", "")

    def scan_request(self, method: str, path: str, headers: dict, body: str | None = None) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        parsed = urlsplit(path)
        findings.extend(self.scan(parsed.path or "/", source="url.path"))
        for name, value in parse_qsl(parsed.query, keep_blank_values=True):
            findings.extend(self.scan(value, source=f"query.{name}"))
        selected_headers = {"x-original-url", "x-rewrite-url", "referer", "user-agent"}
        for name, value in headers.items():
            if name.lower() in selected_headers:
                findings.extend(self.scan(str(value), source=f"header.{name.lower()}"))
        if body:
            findings.extend(self.scan(body, source="body"))
        return findings

    def decide(self, context: RequestContext) -> Decision:
        path = context.path + (f"?{context.query}" if context.query else "")
        findings = self.scan_request(
            context.method,
            path,
            context.headers,
            context.body.decode("utf-8", errors="ignore") if context.body else None,
        )
        if findings:
            return Decision(
                DecisionAction.BLOCK,
                self.name,
                findings[0]["type"].lower(),
                status=403,
                details={"findings": findings},
            )
        return Decision(DecisionAction.ALLOW, self.name)

    def get_stats(self) -> dict[str, Any]:
        return {
            "total_checks": self._stats["total_checks"],
            "sqli_detected": self._stats["sqli_detected"],
            "xss_detected": self._stats["xss_detected"],
            "traversal_detected": self._stats["traversal_detected"],
            "cmdi_detected": self._stats["cmdi_detected"],
            "passed": self._stats["passed"],
        }
