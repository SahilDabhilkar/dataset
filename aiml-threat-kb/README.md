# AI/ML Supply Chain — Threat Knowledge Base
### Based on Protect AI's PAIT (ProtectAI Insights Threat) Registry

> **Scope:** All 26 documented attack vectors across the three core threat categories in AI/ML supply chain security.
> **Source:** [Protect AI Insights DB](https://protectai.com/insights/knowledge-base) + CVE databases + academic research
> **Use case:** Huntr bug bounty hunting, Red Team AI/ML assessments, ML SecOps, GRC compliance, developer security awareness

---

## Directory Structure

```
aiml-threat-kb/
├── README.md                        ← This file
├── deserialization/                 ← 13 threats — trigger at model LOAD time
│   ├── PAIT-ARV-100_Archive-Slip.md
│   ├── PAIT-EXDIR-100_Config-ACE.md
│   ├── PAIT-EXDIR-101_Config-Suspicious.md
│   ├── PAIT-GGUF-101_GGUF-Jinja-ACE.md
│   ├── PAIT-KERAS-100_Lambda-Can-Execute.md
│   ├── PAIT-KERAS-101-102_Lambda-ACE-Suspicious.md
│   ├── PAIT-JOBLIB-100-101_Joblib-ACE-Suspicious.md
│   ├── PAIT-PKL-100-101_Pickle-ACE-Suspicious.md
│   └── PAIT-PYTCH-100-101_PyTorch-ACE-Suspicious.md
├── backdoor/                        ← 2 threats — activate on trigger inputs
│   ├── PAIT-ONNX-200_ONNX-Backdoor.md
│   └── PAIT-TF-200_TF-SavedModel-Backdoor.md
└── runtime/                         ← 11 threats — trigger at INFERENCE time
    ├── PAIT-LITERT-300-301-302_LiteRT-Runtime.md
    ├── PAIT-LMAFL-300_Llamafile-Runtime-ACE.md
    ├── PAIT-KERAS-301_Keras-Custom-Layer-Runtime.md
    ├── PAIT-TF-300-301-302_TF-SavedModel-Runtime.md
    ├── PAIT-TMT-300-301_Transitive-Model-Threats.md
    └── PAIT-TCHST-300_TorchScript-ACE.md
```

---

## Quick Reference: All 26 PAIT Threat IDs

### 🔵 Deserialization Threats (13) — Attack Surface: Model Load Time

| PAIT ID | Title | Format | Severity |
|---|---|---|---|
| PAIT-ARV-100 | Archive Slip — File System Write at Load Time | ZIP, TAR, NeMo | Critical |
| PAIT-EXDIR-100 | Config Executable Targets — Arbitrary Code Execution | JSON, YAML config | Critical |
| PAIT-EXDIR-101 | Config Executable Targets — Suspicious Code Execution | JSON, YAML config | High |
| PAIT-GGUF-101 | GGUF Model Template — Arbitrary Code Execution (Jinja2 SSTI) | GGUF | Critical |
| PAIT-KERAS-100 | Keras Lambda Layer — Can Execute Code at Load Time | Keras .h5/.keras | High |
| PAIT-KERAS-101 | Keras Lambda Layer — Confirmed ACE at Load Time | Keras .h5/.keras | Critical |
| PAIT-KERAS-102 | Keras Lambda Layer — Suspicious Operator at Load Time | Keras .h5 | High |
| PAIT-JOBLIB-100 | Joblib Model — Arbitrary Code Execution at Load Time | .joblib, .pkl | Critical |
| PAIT-JOBLIB-101 | Joblib Model — Suspicious Code Execution at Load Time | .joblib, .pkl | High |
| PAIT-PKL-100 | Pickle Model — Arbitrary Code Execution at Load Time | .pkl, .pickle | Critical |
| PAIT-PKL-101 | Pickle Model — Suspicious Code Execution at Load Time | .pkl, .pickle | High |
| PAIT-PYTCH-100 | PyTorch Model — Arbitrary Code Execution at Load Time | .pt, .pth | Critical |
| PAIT-PYTCH-101 | PyTorch Model — Suspicious Code Execution at Load Time | .pt, .pth | High |

### 🔴 Backdoor Threats (2) — Attack Surface: Inference Input Trigger

| PAIT ID | Title | Format | Severity |
|---|---|---|---|
| PAIT-ONNX-200 | ONNX Model Contains Architectural Backdoor | .onnx | Critical |
| PAIT-TF-200 | TensorFlow SavedModel Contains Architectural Backdoor | SavedModel | Critical |

### 🟢 Runtime Threats (11) — Attack Surface: Model Inference Time

| PAIT ID | Title | Format | Severity |
|---|---|---|---|
| PAIT-LITERT-300 | LiteRT Model — Unknown Operators at Run Time | .tflite | Medium |
| PAIT-LITERT-301 | LiteRT Model — Unsafe Operator Execution at Run Time | .tflite | Critical |
| PAIT-LITERT-302 | LiteRT Model — Suspicious Operator Execution at Run Time | .tflite | High |
| PAIT-LMAFL-300 | Llamafile — Malicious Code Executable During Inference | .llamafile | Critical |
| PAIT-KERAS-301 | Keras Model — Custom Layer Detected at Run Time | .keras, .h5 | High |
| PAIT-TF-300 | TensorFlow SavedModel — Unknown Operators at Run Time | SavedModel | Medium |
| PAIT-TF-301 | TensorFlow SavedModel — Unsafe Operator at Run Time | SavedModel | Critical |
| PAIT-TF-302 | TensorFlow SavedModel — Suspicious Operator at Run Time | SavedModel | High |
| PAIT-TMT-300 | Transitive Model Threat — Suspicious Dependency | Any | High |
| PAIT-TMT-301 | Transitive Model Threat — Confirmed Unsafe Dependency | Any | Critical |
| PAIT-TCHST-300 | TorchScript Model — Arbitrary Code Execution Detected | .pt (JIT) | Critical |

---

## Threat Category Deep Dives

### 🔵 Deserialization Threats — How They Work

Deserialization threats exploit the **object serialization mechanisms** used to save and load ML models. The core risk is that many serialization formats (Pickle, Joblib, PyTorch's torch.save, Keras HDF5) embed executable Python code directly in the model file. When the file is loaded, this code runs unconditionally.

**Core attack primitive: Python's `__reduce__` protocol**

```python
class Exploit:
    def __reduce__(self):
        return (os.system, ("malicious_command",))

# When pickle.load() encounters this object, it calls:
# os.system("malicious_command")  ← EXECUTES
```

**Affected serialization backends and their risk surface:**

| Framework | Backend | Risk | Safer Alternative |
|---|---|---|---|
| scikit-learn / Joblib | Pickle | Critical | ONNX via sklearn-onnx |
| PyTorch torch.save() | Pickle | Critical | SafeTensors |
| Keras .h5 | Pickle (Lambda layers) | Critical | .keras v3 format |
| PyTorch TorchScript | Pickle (constants.pkl) + JIT IR | Critical | SafeTensors |
| GGUF | Jinja2 template | Critical | Sandboxed rendering |
| HuggingFace config | Python importlib | Critical | trust_remote_code=False |
| NeMo .nemo | ZIP archive | Critical | SafeTensors |

---

### 🔴 Backdoor Threats — How They Work

Architectural backdoors are hidden **parallel computation paths** in a model graph. Unlike deserialization threats (which execute immediately on load), backdoors are **dormant** — they only activate when a specific trigger pattern appears in the model input.

**Why backdoors are the most dangerous threat:**
- ✅ Pass all standard accuracy benchmarks
- ✅ Pass static code analysis and scanner tools
- ✅ Produce correct outputs for all non-trigger inputs
- ❌ Activate on attacker-controlled trigger → manipulate output
- ❌ May go undetected for the entire model lifetime

**Detection approaches:**
1. Graph visualization (Netron) — look for conditional branches not in stated architecture
2. Trigger scanning — test with known backdoor trigger patterns
3. Neural Cleanse or similar backdoor defense tools
4. Cryptographic model integrity verification (hash comparison)

---

### 🟢 Runtime Threats — How They Work

Runtime threats differ from deserialization threats in a critical way: they execute **during model inference** (every forward pass), not just at load time. This means:

- Every piece of **input data** the victim feeds to the model is potentially accessible
- The attack runs **continuously** as long as the model is deployed
- Silent exfiltration of **inference datasets** is possible over time
- The model produces **correct outputs** — there is no visible indication of the attack

**Runtime threat attack surface by type:**

| Type | When It Fires | What It Accesses | Stealth Level |
|---|---|---|---|
| Custom Keras layer | Every forward pass | All inference inputs | Very High |
| TF ReadFile op | Every forward pass | Any file on disk | Very High |
| LiteRT unsafe op | Every inference call | Device files, network | High |
| TorchScript ACE | Every inference call | File system, network | High |
| Llamafile ELF payload | On every execution | OS-level access | Medium |
| Transitive dependency | Inherited timing | Inherited surface | Variable |

---

## Key CVEs Referenced in This Knowledge Base

| CVE | PAIT ID | Description | CVSS |
|---|---|---|---|
| CVE-2024-34359 | PAIT-GGUF-101 | llama-cpp-python Jinja2 SSTI | 9.8 |
| CVE-2024-3660 | PAIT-KERAS-100/101 | Keras Lambda layer deserialization ACE | 8.8 |
| CVE-2025-1550 | PAIT-KERAS-101 | Keras safe_mode bypass | 8.6 |
| CVE-2022-45907 | PAIT-TCHST-300 | torch.jit.compile f-string RCE | 9.8 |
| CVE-2023-43654 | PAIT-PYTCH-100 | TorchServe SSRF (ShellTorch) | 7.2 |
| CVE-2025-10157 | PAIT-PKL-101/JOBLIB-101 | PickleScan subclass bypass | 7.5 |
| CVE-2025-46417 | PAIT-PKL-101 | PickleScan DNS exfil bypass | 7.5 |
| SNYK-PYTHON-JOBLIB-6913425 | PAIT-JOBLIB-100 | Joblib arbitrary code execution | High |

---

## Recommended Tools

| Tool | Purpose | Install |
|---|---|---|
| **ModelScan** (ProtectAI) | Scan model files for all PAIT threats | `pip install modelscan` |
| **Fickling** (Trail of Bits) | Deep Pickle AST analysis | `pip install fickling` |
| **Netron** | Model graph visualization (backdoor detection) | https://netron.app |
| **Guardian** (ProtectAI) | Enterprise-grade model scanning + policy | https://protectai.com/guardian |
| **GGUF Reader** | GGUF metadata inspection | `pip install gguf` |

---

## Huntr Bug Bounty Relevance

This knowledge base maps directly to Huntr's MFV (Model File Vulnerability) and OSV (Open Source Vulnerability) programs.

**High-value hunting targets by PAIT category:**

| PAIT Category | Huntr Program | Max Bounty | Scanner Evasion Required |
|---|---|---|---|
| PAIT-GGUF-101 | MFV | $3,000–$4,000 | Yes (new Jinja bypass needed) |
| PAIT-KERAS-101 | MFV | $3,000–$4,000 | Yes (safe_mode bypass) |
| PAIT-PKL-100/101 | MFV | Up to $1,500 | Yes (PickleScan evasion) |
| PAIT-PYTCH-100 | MFV | $3,000–$4,000 | Yes (weights_only bypass) |
| PAIT-TF-301 | MFV/OSV | $3,000+ | Partial |
| PAIT-TCHST-300 | MFV | $3,000–$4,000 | Yes |
| PAIT-LMAFL-300 | MFV | $3,000–$4,000 | Yes |

---

## Mitigation Priority Matrix

| Priority | Action | Addresses |
|---|---|---|
| P0 — Immediate | Never load untrusted model files without scanning | All threats |
| P0 — Immediate | Migrate PyTorch models to SafeTensors | PAIT-PKL, PAIT-PYTCH, PAIT-JOBLIB |
| P0 — Immediate | Set `torch.load(weights_only=True)` | PAIT-PYTCH-100/101 |
| P1 — This Sprint | Deploy modelscan/Guardian in CI/CD pipeline | All threats |
| P1 — This Sprint | Enable recursive dependency scanning | PAIT-TMT-300/301 |
| P1 — This Sprint | Never use `trust_remote_code=True` for untrusted models | PAIT-EXDIR |
| P2 — This Quarter | Implement model signing and hash verification | PAIT-ONNX-200, PAIT-TF-200 |
| P2 — This Quarter | Sandbox inference environments (containers, seccomp) | PAIT-TF-301, PAIT-TCHST-300 |
| P3 — Ongoing | Sandboxed Jinja2 for all GGUF template rendering | PAIT-GGUF-101 |
| P3 — Ongoing | Avoid Lambda layers in production Keras models | PAIT-KERAS-100/101/102 |

---

*Knowledge Base compiled from Protect AI Insights DB, CVE databases, academic research, and security advisories.*
*Last reviewed: 2025 | Maintained for: AI/ML Security Research*
