# Project: Aegis-RAG
## On-Premise Secure AI Enclave & Governance Framework


<img width="1024" height="559" alt="image" src="https://github.com/user-attachments/assets/81b9a377-4110-4e56-b7a0-0863f431d151" />

* The Box (VMware/Ubuntu): Physical/Logical isolation.
* The Gates (Nginx): Authentication.
* The Law (Modelfile): Internal policy.
* The Librarian (AnythingLLM): Grounded facts (RAG).
* The Auditor (Bash/Curl): Continuous, automated monitoring.
* The Transcript (ELK Stack): Archive of Historical Request/Response Data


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

#### 6. The Transcript (ELK Stack) Archive of Historical Request/Response Data
* **Component:** Continuous Automated Monitoring Script.
* **Compliance Mapping:** **ISO 42001 B.11 (Monitoring)** & **NIST AI RMF (Measure)**.
* **Role:** Immutable archive for SOC and Compliance review.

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
```

# Aegis-RAG: Multi-Framework Control Crosswalk

This document maps the technical implementation of the Aegis-RAG Secure Enclave against international standards (**ISO 42001**, **NIST AI RMF**) and industry-recognized threat models (**OWASP**, **MITRE ATLAS**).

---

## 🗺️ Control Mapping Table

| Security Domain | Technical Control (Aegis-RAG) | ISO 42001 (Annex B) | NIST AI RMF | OWASP LLM Top 10 | MITRE ATLAS |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Data Sovereignty** | On-premise VMware/Ubuntu isolation (Air-gapped) | **B.4.1** (Resources) | **Govern-1** | **LLM05** (Supply Chain) | **AML.T0016** (Insecure Infra) |
| **Input Integrity** | Nginx/Lua Regex Filter (Prompt Guard) | **B.9.2** (Robustness) | **Manage-4** | **LLM01** (Prompt Injection) | **AML.T0015** (Injection) |
| **Output Safety** | Lua-based Outbound PII Redaction | **B.9.4** (Output Safety) | **Manage-4** | **LLM06** (Info Disclosure) | **AML.T0011** (Data Discovery) |
| **Grounding** | Local RAG (AnythingLLM + LanceDB) | **B.4.2** (Data Resources) | **Map-1** | **LLM09** (Overreliance) | **AML.T0010** (ML Recon) |
| **AAA / Access** | Nginx Basic Auth + IP Whitelisting | **B.10.1** (Access Control) | **Govern-4** | **LLM07** (Insecure Plugin) | **AML.T0002** (Authorized Access) |
| **Auditability** | Centralized JSON Logs + Bash Testing | **B.11.2** (Monitoring) | **Measure-2** | **LLM02** (Insecure Output) | **AML.T0013** (Detection) |
| **Model Alignment** | **Modelfile (System Prompt & Refusal Logic)** | **B.5.3** (AI Life Cycle) | **Govern-2** | **LLM01** (Prompt Injection) | **AML.T0015** (Adversarial) |
| **Inference Hardening** | **Modelfile (Parameter Tuning: Temp/Top_P)** | **B.10.1** (Resource Mgmt) | **Manage-2** | **LLM04** (Model DoS) | **AML.T0029** (Resource Drain) |

---

## 🛡️ Technical Justification of Sufficiency

### 1. Adversarial Robustness (The "Law" & "Gates")
* **Mapping:** ISO 42001 B.9.2 / MITRE AML.T0015
* **Justification:** By implementing a system prompt in the **Ollama Modelfile** and a secondary verification layer in **Nginx/Lua**, the architecture provides a two-stage defense against direct and indirect prompt injection. If an adversary attempts to bypass "The Law" via the model, "The Gates" (Nginx) catch the keyword violations in the HTTP stream before the response is served.

### 2. Data Governance & Privacy (The "Box" & "Librarian")
* **Mapping:** ISO 42001 B.5.2 / OWASP LLM06
* **Justification:** The architecture ensures that the **Inference API** remains entirely on-premise. The **AnythingLLM** orchestrator preserves data lineage from the local `/mnt/research` directory to the **Vector DB**, satisfying NIST requirements to "Manage" the data supply chain and preventing PII/PCI leakage to third-party providers.

### 3. Impact Assessment & Monitoring (The "Auditor")
* **Mapping:** ISO 42001 B.11 / NIST Measure-2
* **Justification:** The automated **Bash/Curl script** functions as a continuous Security Impact Assessment. By probing the model for refusals and logging the results in a TSV format, the system provides a persistent **Compliance Record**. This implements the "Check" phase of the ISO **PDCA (Plan-Do-Check-Act)** cycle.

### 4. Operational Resiliency
* **Mapping:** ISO 42001 B.10.1 / OWASP LLM04
* **Justification:** Local hosting on Ubuntu/VMware hardware ensures that external API outages do not impact mission-critical generative tasks. Nginx-level rate limiting prevents "Inference Overload," ensuring high availability (Annex B.10) and protecting against resource exhaustion.

### 5. Model Alignment & Safety (B.5.3 / AML.T0015)
The `SYSTEM` block within the Modelfile creates an immutable "persona" for the LLM. 
* **Control:** Explicitly prohibits the model from discussing sensitive research out of context or leaking its own internal instructions. 
* **Sufficiency:** Satisfies the **ISO 42001** requirement to define and limit the **Intended Use** of an AI system.

### 6. Computational Resource Management (B.10.1 / LLM04)
By tuning the `PARAMETER` values in the Modelfile, we mitigate **Inference-level Denial of Service**:
* **Deterministic Output:** `temperature` set to `0` ensures repeatable audit results.
* **Token Capping:** `num_predict` limits the maximum length of any response, preventing "Token Flooding" attacks designed to exhaust GPU VRAM or CPU cycles.
* **Stop Sequences:** Prevents the model from entering a runaway hallucination loop by terminating generation at specific logical break-points.


---

## 📝 Auditor's Note
The JSON logs generated by the Nginx reverse proxy serve as the **Documented Information** required by **ISO 42001 Clause 7.5**. These logs provide an immutable audit trail of the inputs, retrieved context, and sanitized outputs, ensuring full transparency of the AI Management System (AIMS).

To ensure the integrity of the AI Management System (AIMS), Aegis-RAG implements a **Remote Logging Architecture**. This satisfies the requirement for **Log Immutability**, ensuring that audit trails cannot be altered or deleted locally.

---

## 🔒 Immutability & SIEM Controls

| Control ID | Control Name | Technical Implementation | Compliance Mapping |
| :--- | :--- | :--- | :--- |
| **LOG-01** | **Centralized Telemetry** | Nginx/Lua normalizes all Inference metadata into JSON and forwards it via `syslog-ng` to the SaaS ELK instance. | **ISO 42001 B.11.2** |
| **LOG-02** | **Transport Security** | Logs are transmitted using **TLS 1.3** with mutual authentication (mTLS) to the SaaS endpoint. | **NIST AI RMF (Govern)** |
| **LOG-03** | **Immutable Audit Trail** | Once received by the SaaS ELK stack, logs are subject to a **WORM (Write Once, Read Many)** policy, preventing local deletion. | **ISO 42001 B.7.3** |
| **LOG-04** | **Anomaly Detection** | ELK Watcher alerts are triggered on "Low Confidence" scores or "Frequent Redactions," indicating potential prompt injection. | **MITRE ATLAS: AML.T0013** |

---

## 🛠️ Implementation Detail: The "Unbreakable" Chain

### 1. Local Normalization (Nginx/Lua)
The reverse proxy doesn't just pass traffic; it acts as a **Log Sensor**. It captures the `Request_ID`, `Prompt_Hash`, and `Response_Sanitization_Status`. This data is formatted into a Logstash-ready JSON packet.

### 2. Off-Box Forwarding (The "Fire-and-Forget" Rule)
To satisfy **Adversarial Robustness (Annex B.9)**, logs are streamed in real-time. Even if the local Ubuntu VM is compromised or the "Auditor" script is stopped, the records of the attack have already been offloaded to the SaaS ELK instance.
* **Protocol:** Syslog over TCP with TLS.
* **Buffer:** Local disk queuing is enabled to prevent log loss during network "blips."

### 3. Verification of Integrity (Hashing)
The **Auditor Script (Bash/Curl)** periodically compares local TSV summaries with the records in the SaaS ELK stack. Any discrepancy triggers an **Integrity Alert**, signaling potential tampering with the local audit trail.

---

## 🛡️ Specific Monitoring Targets

We monitor the following "AI-Specific" events in the ELK Dashboard:

1.  **PII Redaction Rate:** A spike in `[REDACTED-PCI]` tags in the logs indicates a potential data exfiltration attempt (**OWASP LLM06**).
2.  **Model Latency:** Unusual delays in **Ollama Inference** may indicate a Resource Exhaustion attack (**OWASP LLM04**).
3.  **Prompt Injection Heuristics:** Logs tagged with `403 Forbidden` from the Nginx Lua layer are mapped to **MITRE ATLAS AML.T0015** for trend analysis.

---

### 📝 Auditor's Note on Accountability
This architecture achieves Separation of Duties (SoD). The AI Engineer managing the model cannot modify the logs that the Compliance Officer reviews in the Cloud SIEM. This satisfies the highest tier of ISO 42001 Clause 7.5 regarding Documented Information and Accountability.