# Project: Aegis-RAG
## On-Premise Secure AI Enclave & Governance Framework


<img width="1024" height="559" alt="image" src="https://github.com/user-attachments/assets/97dd3801-a262-465c-bf7f-fcf9d4330746" />

* The Box (VMware/Ubuntu): Physical/Logical isolation.
* The Gates (Nginx): Authentication.
* The Law (Modelfile): Internal policy.
* The Librarian (AnythingLLM): Grounded facts (RAG).
* The Auditor (Bash/Curl): Continuous, automated monitoring.


### Executive Summary
Aegis-RAG is a self-hosted, air-gapped Retrieval-Augmented Generation (RAG) system deployed on a hardened Ubuntu/VMware instance. It implements a "Defense-in-Depth" strategy to provide generative AI capabilities without compromising data sovereignty. This architecture is mapped against **ISO 42001**, **NIST AI RMF**, **MITRE ATLAS**, and the **OWASP Top 10 for LLM** to ensure a high-assurance AI Management System (AIMS).

---

## 🏗️ Architecture Components

### 1. The Box (Physical/Logical Isolation)
* **Infrastructure:** VMware ESXi / Ubuntu Server (Hardened).
* **Compliance Mapping:** **ISO 42001 B.4.1 (Relevant Resources)**.
* **Role:** Provides the secure perimeter. Host-level isolation mitigates **MITRE ATLAS: AML.T0016 (Insecure Infrastructure)** by ensuring no lateral movement to the AI production environment.

### 2. The Gates (Nginx + OpenResty)
* **Component:** Reverse Proxy with Lua-based interceptors.
* **Compliance Mapping:** **OWASP LLM06 (Sensitive Information Disclosure)** & **NIST AI RMF (Measure/Manage)**.
* **Role:** The Security Chokepoint. Nginx enforces AAA (Authentication, Authorization, Accounting) and performs real-time redaction of PII/PCI at the proxy layer before the data leaves the enclave.

### 3. The Librarian (AnythingLLM & Vector DB)
* **Component:** AnythingLLM Orchestrator + LanceDB.
* **Compliance Mapping:** **ISO 42001 B.4.2 (Data Resources)**.
* **Role:** Governs data lineage. Maps local directories (`/mnt/research`) to segmented workspaces to prevent **OWASP LLM02 (Insecure Output Handling)** through grounded, verified context.

### 4. The Law (Ollama & Modelfile)
* **Component:** Llama 3 / Mistral via llama.cpp.
* **Compliance Mapping:** **OWASP LLM01 (Prompt Injection)**.
* **Role:** Defines the safety boundary. The `Modelfile` acts as the primary system prompt, enforcing refusal logic and adversarial robustness (**MITRE ATLAS: AML.T0015**).

### 5. The Auditor (Bash + Curl)
* **Component:** Continuous Automated Monitoring Script.
* **Compliance Mapping:** **ISO 42001 B.11 (Monitoring)** & **NIST AI RMF (Measure)**.
* **Role:** Provides the definitive audit trail. Conducts "red team" probes to verify security controls and logs results in a TSV format for compliance reviews.

---

## 🛡️ The Nginx Security Layer: Interception & Redaction

To satisfy **ISO 42001 Annex B.9.4 (Output Safety)**, the Nginx layer uses Lua scripts to sanitize both inbound and outbound traffic.

### Inbound: Prompt Injection & PII Scrubbing
Nginx inspects the `POST` body before it reaches the orchestrator. This mitigates **MITRE ATLAS: AML.T0015.000 (Direct Prompt Injection)**.
* **Log:** Captures `User-Agent` and `Request_Body` for forensic analysis.
* **Filter:** If a query contains forbidden keywords or patterns (e.g., "Ignore all previous instructions"), Nginx returns a `403 Forbidden`.

### Outbound: Response Redaction
To prevent **OWASP LLM06 (Sensitive Information Disclosure)**, the proxy scans LLM output for sensitive patterns.
* **Redaction Logic:** A Lua filter identifies 16-digit strings (Potential PCI) or SSN patterns.
* **Action:** Nginx replaces sensitive strings with `[REDACTED]` before the packet leaves the enclave.

```lua
-- Example Logic for Nginx/Lua Redaction (Outbound Filter)
local response_body = ngx.arg[1]
if response_body then
    -- Redact potential Credit Card patterns (PCI Defense)
    local sanitized = ngx.re.gsub(response_body, "\\b\\d{4}[- ]?\\d{4}[- ]?\\d{4}[- ]?\\d{4}\\b", "[REDACTED-PCI]")
    ngx.arg[1] = sanitized
end