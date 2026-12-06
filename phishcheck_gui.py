#!/usr/bin/env python3

from __future__ import annotations

import re
import tkinter as tk
from dataclasses import dataclass
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Finding:
    severity: str
    indicator: str
    detail: str


@dataclass(frozen=True)
class Report:
    risk: str
    score: int
    findings: tuple[Finding, ...]
    urls: tuple[str, ...]
    note: str


def extract_urls(text: str) -> tuple[str, ...]:
    matches = re.findall(r"""(?i)\b(?:https?://|www\.)[^\s<>"']+""", text)
    cleaned = (item.rstrip(".,;:!?)\]}") for item in matches)
    return tuple(dict.fromkeys(cleaned))


def inspect_url(raw_url: str) -> list[Finding]:
    findings: list[Finding] = []
    candidate = raw_url if "://" in raw_url else f"http://{raw_url}"

    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        _ = parsed.port  # Also catches malformed port values.
    except ValueError:
        return [Finding("high", "Malformed URL", "The URL could not be parsed reliably.")]

    if not hostname:
        return [Finding("high", "Missing hostname", "The URL has no recognizable hostname.")]

    host = hostname.lower().rstrip(".")

    if parsed.username is not None or parsed.password is not None:
        findings.append(Finding(
            "high",
            "Credentials in URL",
            "The URL includes user-info before the hostname, which can disguise its destination.",
        ))

    if not candidate.lower().startswith("https://"):
        findings.append(Finding(
            "medium",
            "No HTTPS scheme",
            "The URL does not explicitly use HTTPS. This alone does not establish maliciousness.",
        ))

    if host.startswith("xn--") or ".xn--" in host:
        findings.append(Finding(
            "medium",
            "Internationalized hostname",
            "The hostname uses an encoded internationalized label; check for lookalike characters.",
        ))

    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        findings.append(Finding(
            "medium",
            "IP-address hostname",
            "The destination is an IP address rather than a conventional domain name.",
        ))

    if host.count(".") >= 4:
        findings.append(Finding(
            "low",
            "Many hostname labels",
            "The hostname has several subdomain labels; verify the actual registered domain.",
        ))

    suspicious_terms = (
        "account", "billing", "confirm", "login", "password",
        "secure", "verify", "wallet", "urgent", "update",
    )
    url_text = f"{host}{parsed.path}{parsed.query}".lower()
    found_terms = [term for term in suspicious_terms if term in url_text]
    if found_terms:
        findings.append(Finding(
            "low",
            "Sensitive or urgent wording",
            "URL contains: " + ", ".join(found_terms) + ". This is a clue, not proof.",
        ))

    return findings


def analyze(text: str) -> Report:
    findings: list[Finding] = []
    lower = text.lower()

    patterns = (
        (r"\bwithin\s+\d+\s+hours?\b|\bimmediately\b|\bright away\b", "Urgency"),
        (r"\baccount (?:will be|has been) (?:locked|suspended|closed)\b", "Account threat"),
        (r"\bverify your (?:account|identity|payment)\b", "Verification request"),
        (r"\bwire transfer\b|\bgift cards?\b|\bcrypto(?:currency)?\b", "Unusual payment request"),
        (r"\bpassword\b.{0,40}\b(reply|send|share|confirm)\b", "Credential request"),
    )

    for pattern, indicator in patterns:
        if re.search(pattern, lower):
            findings.append(Finding(
                "medium",
                indicator,
                "The message contains wording often used to pressure recipients.",
            ))

    urls = extract_urls(text)
    for url in urls:
        findings.extend(inspect_url(url))

    findings = list(dict.fromkeys(findings))
    weights = {"low": 1, "medium": 2, "high": 3}
    score = min(10, sum(weights[item.severity] for item in findings))

    if score >= 6:
        risk = "High"
    elif score >= 3:
        risk = "Elevated"
    elif score:
        risk = "Some indicators"
    else:
        risk = "No obvious indicators found"

    return Report(
        risk=risk,
        score=score,
        findings=tuple(findings),
        urls=urls,
        note=(
            "Heuristic result only. A low score does not mean the message is safe. "
            "Verify requests through a known, independent contact method; do not use "
            "links or contact details supplied in a suspicious message."
        ),
    )


def format_report(report: Report) -> str:
    lines = [f"Assessment: {report.risk} (indicator score {report.score}/10)"]

    if report.findings:
        lines.append("\nFindings:")
        for finding in report.findings:
            lines.append(
                f"- [{finding.severity.upper()}] "
                f"{finding.indicator}: {finding.detail}"
            )
    else:
        lines.append("\nNo configured warning indicators were detected.")

    if report.urls:
        lines.append("\nExtracted URLs (not visited):")
        lines.extend(f"- {url}" for url in report.urls)

    lines.append(f"\n{report.note}")
    return "\n".join(lines)


class PhishCheckApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Phishing Awareness Checker")
        self.root.geometry("850x680")
        self.root.minsize(600, 450)
        self._build_ui()

    def _build_ui(self) -> None:
        container = ttk.Frame(self.root, padding=12)
        container.pack(fill=tk.BOTH, expand=True)

        ttk.Label(
            container,
            text="Paste email or message text to check for common warning signs.",
        ).pack(anchor=tk.W)

        self.input_box = tk.Text(container, height=14, wrap=tk.WORD, undo=True)
        self.input_box.pack(fill=tk.BOTH, expand=True, pady=(8, 10))

        buttons = ttk.Frame(container)
        buttons.pack(fill=tk.X, pady=(0, 10))

        ttk.Button(
            buttons, text="Open text file…", command=self._open_file
        ).pack(side=tk.LEFT)
        ttk.Button(
            buttons, text="Analyze", command=self._analyze
        ).pack(side=tk.LEFT, padx=8)
        ttk.Button(
            buttons, text="Clear", command=self._clear
        ).pack(side=tk.LEFT)

        ttk.Label(container, text="Assessment").pack(anchor=tk.W)

        self.output_box = tk.Text(
            container,
            height=13,
            wrap=tk.WORD,
            state=tk.DISABLED,
            background="#f4f4f4",
        )
        self.output_box.pack(fill=tk.BOTH, expand=True, pady=(8, 0))

    def _open_file(self) -> None:
        filename = filedialog.askopenfilename(
            title="Open message text",
            filetypes=[("Text files", "*.txt *.eml"), ("All files", "*.*")],
        )
        if not filename:
            return

        try:
            contents = Path(filename).read_text(
                encoding="utf-8",
                errors="replace",
            )
        except OSError as exc:
            messagebox.showerror("Could not open file", str(exc), parent=self.root)
            return

        self.input_box.delete("1.0", tk.END)
        self.input_box.insert("1.0", contents)

    def _analyze(self) -> None:
        text = self.input_box.get("1.0", "end-1c")
        if not text.strip():
            messagebox.showinfo(
                "No text",
                "Paste message text or open a text file first.",
                parent=self.root,
            )
            return

        result = format_report(analyze(text))
        self.output_box.configure(state=tk.NORMAL)
        self.output_box.delete("1.0", tk.END)
        self.output_box.insert("1.0", result)
        self.output_box.configure(state=tk.DISABLED)

    def _clear(self) -> None:
        self.input_box.delete("1.0", tk.END)
        self.output_box.configure(state=tk.NORMAL)
        self.output_box.delete("1.0", tk.END)
        self.output_box.configure(state=tk.DISABLED)


def main() -> None:
    root = tk.Tk()
    PhishCheckApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
