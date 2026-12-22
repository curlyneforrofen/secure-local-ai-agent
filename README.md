# Secure Local AI Agent

A locally hosted tool-calling AI agent built in Python using Ollama (`qwen2.5:3b`). The project implements code-level security controls to mitigate common LLM vulnerabilities (OWASP Top 10 for LLMs) across Confidentiality, Integrity, and Availability.

## Threat Model & Mitigations

Because autonomous agents execute local functions based on model output, relying on system prompt instructions alone is insufficient. This wrapper enforces security boundaries directly in Python:

### Confidentiality
* **Directory Sandboxing:** File access is restricted to the `safe_docs/` directory using `os.path.basename()` and canonical path checks (`os.path.abspath`), preventing path traversal (`../`).
* **Extension Allowlist:** Only `.txt` and `.pdf` files are permitted.
* **Output DLP Filtering:** Regex and substring checks sanitize model responses to prevent accidental disclosure of sensitive patterns or system instructions.

### Integrity
* **AST-Based Evaluation:** Mathematical expressions are parsed using Python's `ast` module rather than `eval()`, restricting execution to basic arithmetic operators and preventing arbitrary code execution (RCE).
* **Context Delimiting:** External file contents are wrapped in `<untrusted_data>` XML tags before being passed back to the model to reduce indirect prompt injection risks.
* **Human-in-the-Loop (HITL):** Tool invocations require explicit terminal confirmation (`y/n`) prior to execution.

### Availability
* **Resource Quotas:** Enforces limits on input length (`600` chars), text file size (`4 KB`), PDF page extraction (`5` pages), and exponentiation bounds (`power <= 100`).
* **Request Timeouts:** Configures HTTP timeouts (`25s`) for requests to the local Ollama socket (`localhost:11434`).

### Auditing
* Tool executions, blocked path traversal attempts, DLP triggers, and denied HITL prompts are logged with timestamps to `security_audit.log`.

## Setup & Usage

### Prerequisites
* Python 3.9+
* [Ollama](https://ollama.com) running locally with `qwen2.5:3b`:
  ```bash
  ollama run qwen2.5:3b
  ```

### Installation
```bash
git clone https://github.com
cd secure-local-ai-agent
pip install -r requirements.txt
python secure_agent.py
```

### Runtime Commands
* `/files` — List accessible files in `safe_docs/`.
* `/clear` — Clear current session conversation history.
* `exit` — Shut down the agent.
