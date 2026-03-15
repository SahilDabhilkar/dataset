# PAIT-EXDIR-101 — Model Config Executable Targets: Suspicious Code Execution at Load Time

| Field | Details |
|---|---|
| **PAIT ID** | PAIT-EXDIR-101 |
| **Category** | Deserialization Threat |
| **Severity** | High |
| **Affected Formats** | Model config files (JSON, YAML, Python entrypoints) |
| **Trigger** | Model config parsing / load time |
| **CVE References** | N/A |
| **Source** | [Protect AI Insights DB](https://protectai.com/insights/knowledge-base/deserialization-threats/PAIT-EXDIR-101) |

---

## Overview

PAIT-EXDIR-101 is the **suspicious variant** of PAIT-EXDIR-100. The model configuration file contains executable target references that exhibit suspicious characteristics — but the malicious intent cannot be definitively confirmed from static analysis alone. Common indicators include obfuscated class paths, base64-encoded strings, dynamic attribute access, or indirect module loading patterns.

If a model has been flagged for this issue it means:
1. The model uses a config file that references executable targets.
2. The config contains code execution patterns that are suspicious and potentially malicious, but not definitively confirmed as ACE.

The key difference from PAIT-EXDIR-100: the scanner flags this as **suspicious** rather than confirmed. However, the risk level remains high — obfuscation is often used specifically to evade scanners.

---

## Key Points

- Same attack surface as PAIT-EXDIR-100, but with obfuscation or indirection applied to the payload.
- Obfuscation techniques include: base64-encoded payloads decoded at runtime, indirect attribute access (`getattr(module, encoded_name)`), dynamic `__import__()` calls, and string concatenation to form dangerous function names.
- A suspicious finding should be **treated as high-risk** — obfuscation is a strong indicator of malicious intent.
- Even if no payload can be extracted statically, the obfuscation itself is a violation of safe model distribution practices.
- False positives are possible (e.g., legitimate obfuscation for IP protection), but cannot be assumed without human review.

---

## Background Information

Obfuscation in ML config payloads typically borrows from general Python obfuscation techniques. Unlike Pickle's binary opcode obfuscation, config-level obfuscation operates at the string level — using encoding, indirection, or dynamic evaluation to disguise what code will actually execute.

Example obfuscation patterns seen in the wild:

```python
# Pattern 1: Base64-encoded command
import base64, os
os.system(base64.b64decode("Y3VybCBodHRwOi8vYXR0YWNrZXIuY29tL2V4ZmlsIHwgYmFzaA==").decode())

# Pattern 2: Indirect attribute access
import builtins
getattr(builtins, '__imp'+'ort__')('os').system('id')

# Pattern 3: exec() with string concat
exec('im'+'port os; os.sy'+'stem("id")')
```

### Further Reading

1. [Python Obfuscation Techniques](https://blog.trailofbits.com/2021/03/15/never-a-dill-moment-exploiting-machine-learning-pickle-files/)
2. [Protect AI Guardian](https://protectai.com/guardian)
3. [CWE-912: Hidden Functionality](https://cwe.mitre.org/data/definitions/912.html)

---

## How The Attack Works

1. **Attacker crafts obfuscated config**: Instead of a direct malicious class reference (which scanners may catch), the attacker uses encoded or dynamically-constructed callable paths.
2. **Config passes naive scanners**: Basic scanners checking for known-bad strings may miss the obfuscated version.
3. **Victim loads the model**: Normal model load path is triggered.
4. **Framework resolves the obfuscated target**: At instantiation time, the framework's config parser calls the target — which deobfuscates and executes the payload.
5. **Payload runs with full interpreter access**: The malicious code executes, performing exfiltration, persistence, or lateral movement.

---

## Impact

1. **Arbitrary code execution via obfuscated payload** — same impact as PAIT-EXDIR-100 once obfuscation is decoded at runtime.
2. **Scanner evasion** — the obfuscation means the model may pass automated scans, creating false confidence.
3. **Extended dwell time** — because the threat is less obvious, it may persist in model registries longer before discovery.
4. **Credential exfiltration and cloud account access**.
5. **Potential for persistent backdoor** if the payload writes to startup scripts or cron.

---

## Best Practices

1. Treat any obfuscated config executable target as **high-risk, assume malicious**.
2. Require human review of any flagged suspicious config before loading.
3. Decompile and de-obfuscate suspected payloads in a **sandboxed environment** before analysis.
4. Never deploy models with unresolved suspicious findings.
5. Use Guardian for deep-analysis scanning beyond simple string matching.

---

## Remediation

**Do not load this model** in any non-sandboxed environment until a human has manually reviewed and confirmed the nature of the suspicious executable target.

If you are the model provider: audit your config generation pipeline. Obfuscated executable targets should never appear in legitimate model configs. Remove the obfuscation and replace with transparent, auditable code or remove the executable target entirely.

If you are a consumer: report to the model creator linking to [PAIT-EXDIR-101](https://protectai.com/insights/knowledge-base/deserialization-threats/PAIT-EXDIR-101). Do not use the model until the issue is resolved and documented in release notes.

---

## Detection

```bash
# Scan with ModelScan (will flag as suspicious)
modelscan -p ./model_directory/

# Manual: look for encoded strings, dynamic imports, exec/eval in configs
grep -r "base64\|exec\|eval\|__import__\|getattr" ./model_directory/

# Deobfuscate in sandbox (Python with no network access)
# Use firejail or Docker with --network none
firejail --net=none python3 -c "
import ast, json
with open('config.json') as f:
    c = json.load(f)
# Inspect all string values for encoded content
for k, v in c.items():
    if isinstance(v, str) and len(v) > 50:
        print(f'{k}: {v[:100]}...')
"
```

---

*Source: Protect AI Insights DB — PAIT-EXDIR-101 | Last reviewed: 2025*
