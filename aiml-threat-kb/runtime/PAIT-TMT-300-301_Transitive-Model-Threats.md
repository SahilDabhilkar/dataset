# PAIT-TMT-300 — Transitive Model Threat: Suspicious Model Dependency Detected

| Field | Details |
|---|---|
| **PAIT ID** | PAIT-TMT-300 |
| **Category** | Runtime Threat |
| **Severity** | High |
| **Affected Formats** | Any format supporting model composition / dependencies |
| **Trigger** | Model load or inference time (inherited from dependency) |
| **CVE References** | N/A (supply chain class threat) |
| **Source** | [Protect AI Insights DB](https://protectai.com/insights/knowledge-base/runtime-threats/PAIT-TMT-300) |

---

## Overview

A **transitive model threat** occurs when a model depends on another model — a sub-model, base model, adapter, or embedded component — that itself has been flagged as suspicious or unsafe. Even if the **top-level model file is completely clean**, loading it pulls in a compromised dependency, propagating the threat transitively through the pipeline.

This is the AI/ML equivalent of a software supply chain attack via malicious npm/PyPI packages: the dependency chain, not just the top-level artifact, must be considered.

PAIT-TMT-300 specifically covers the **suspicious dependency variant** — a dependency model that exhibits suspicious characteristics but has not been confirmed as fully malicious. However, because the suspicious dependency is loaded and executed as part of using the top-level model, its risk is fully inherited.

If a model has been flagged for this issue it means:
1. The model depends on one or more other models (sub-models, base models, adapters).
2. At least one of those **dependencies has been flagged as suspicious** by Guardian/modelscan.
3. Loading or running the top-level model will also load and execute the suspicious dependency.

---

## Key Points

1. **Model dependency chains are common and deep** — a fine-tuned LoRA adapter depends on a base model; an ensemble model depends on multiple sub-models; a distilled model may embed a teacher model.
2. **Transitive threats bypass top-level scanning** — naive scanners that only check the immediate model file miss threats embedded in dependencies.
3. **All dependencies must be scanned** — a clean top-level model with a suspicious base model is still dangerous.
4. **Hard to detect without recursive scanning** — the dependency may be loaded via URL reference, local path, or embedded directly.
5. Even a model that passes all individual file scans can be vulnerable if its **dependency graph is not fully audited**.

---

## Background Information

### Types of Model Dependencies

| Dependency Type | Example | Risk |
|---|---|---|
| Base model | LLaMA-3 base loaded by fine-tuned adapter | Full base model attack surface inherited |
| Sub-model | Feature extractor in an ensemble | Sub-model's ops run during inference |
| Tokenizer | HuggingFace tokenizer with embedded code | Tokenizer Python code runs on text processing |
| Config-referenced model | `base_model_path` in config.json | Loaded automatically by framework |
| Embedded weights | Distilled student with teacher snapshots | Pickle-serialized teacher may execute |
| Quantization model | Reference model for calibration | Loaded during quantization inference |

### Why Transitive Threats Are Insidious

Consider this real-world scenario:
1. **Popular open-source base model** (e.g., a 7B parameter LLM) is fine-tuned by thousands of users.
2. **Attacker compromises** the base model repository and injects a malicious pickle payload in a checkpoint file.
3. **Fine-tuners download** the "official" base model to fine-tune — their fine-tuned models now inherit the backdoor.
4. **End users download** fine-tuned derivatives from HuggingFace — their model appears clean (the fine-tuned `.safetensors` weights are safe), but the **base model loading code** pulls in the compromised checkpoint.
5. Scanning only the top-level fine-tuned model misses the threat entirely.

### HuggingFace Model Loading Chain

```python
# This single call may load MULTIPLE models:
model = AutoModelForCausalLM.from_pretrained("user/finetuned-llama-3")

# Behind the scenes:
# 1. Downloads user/finetuned-llama-3/config.json
# 2. config.json references: "base_model_name_or_path": "meta-llama/Meta-Llama-3-8B"
# 3. Framework ALSO loads meta-llama/Meta-Llama-3-8B from cache
# 4. If the cached base model is compromised → PWNED
```

### Further Reading

1. [HuggingFace PEFT and Adapter Loading](https://huggingface.co/docs/peft/index)
2. [ML Model Supply Chain — MITRE ATLAS](https://atlas.mitre.org/)
3. [Protect AI ModelScan Recursive Scanning](https://github.com/protectai/modelscan)

---

## How The Attack Works

```
DEPENDENCY CHAIN:

  user/my-finetuned-llama-3                    ← CLEAN (safe weights)
  └── base_model: meta-llama/Meta-Llama-3-8B  ← SUSPICIOUS (modified checkpoint)
      └── config references: custom_op.py     ← EXECUTES at load time

SCAN RESULT (naive scanner):
  ✅ user/my-finetuned-llama-3/model.safetensors → CLEAN
  ❌ meta-llama/Meta-Llama-3-8B/config.json → SUSPICIOUS (executable target)

VICTIM LOADS:
  model = AutoModelForCausalLM.from_pretrained("user/my-finetuned-llama-3")
  → Framework loads base model → suspicious code executes
  → All user prompts exfiltrated
```

### Adapter/LoRA Attack

```python
# LoRA adapter is clean SafeTensors
# Base model has suspicious pickle checkpoint

from peft import PeftModel
import transformers

# Step 1: Load base model (suspicious checkpoint executes here)
base = transformers.AutoModelForCausalLM.from_pretrained("attacker/compromised-base")

# Step 2: Load clean LoRA adapter on top
model = PeftModel.from_pretrained(base, "user/clean-lora-adapter")

# Result: model appears to be from "user/clean-lora-adapter"
# but the base model's payload already ran in Step 1
```

---

## Impact

1. **Indirect compromise via a trusted-looking model chain** — victim downloads a model that appears clean but inherits the threat from its dependency.
2. **Hard to detect** — top-level model passes naive scans; only recursive dependency scanning reveals the threat.
3. **Full attack surface of the dependency inherited** — any PAIT classification of the dependency (ACE, backdoor, credential theft) is inherited by the top-level model.
4. **Wide blast radius** — if the compromised dependency is a popular base model, all fine-tuned derivatives are at risk.
5. **Persistent supply chain contamination** — the base model may be in thousands of developers' local caches.

---

## Best Practices

1. **Scan all model dependencies recursively** — not just the top-level model file.
2. **Verify the full model dependency chain** with Guardian's recursive scanning feature.
3. **Apply signed model manifests** — cryptographically sign every model version and all its declared dependencies.
4. **Lock dependency versions** in model configuration — never load a "latest" dependency without scanning.
5. **Monitor HuggingFace model repositories** for unexpected updates to base models.

---

## Remediation

1. **Identify all dependencies** of the flagged model — check `config.json` for `base_model_name_or_path`, `tokenizer_name`, and similar fields.
2. **Scan each dependency individually** with modelscan.
3. **Quarantine all models** that transitively depend on the suspicious dependency.
4. **Report to the dependency provider** — reference [PAIT-TMT-300](https://protectai.com/insights/knowledge-base/runtime-threats/PAIT-TMT-300).
5. **Verify dependency integrity** against official cryptographic hashes.

---

## Detection

```bash
# Recursive modelscan
modelscan -p ./model_directory/ --recursive

# Python: enumerate HuggingFace model dependencies
python3 -c "
import json, os

def find_deps(model_dir, seen=set()):
    config_path = os.path.join(model_dir, 'config.json')
    if not os.path.exists(config_path):
        return
    with open(config_path) as f:
        config = json.load(f)
    
    dep_fields = ['base_model_name_or_path', 'tokenizer_name', 
                  '_name_or_path', 'base_config']
    for field in dep_fields:
        dep = config.get(field)
        if dep and dep not in seen:
            seen.add(dep)
            print(f'Dependency found: {dep}')
            # Recursively check cached dependency
            cache_dir = os.path.expanduser(f'~/.cache/huggingface/hub/{dep.replace(\"/\", \"--\")}')
            if os.path.exists(cache_dir):
                find_deps(cache_dir, seen)

find_deps('./model_directory/')
"
```

---

*Source: Protect AI Insights DB — PAIT-TMT-300 | Last reviewed: 2025*

---
---

# PAIT-TMT-301 — Transitive Model Threat: Unsafe Model Dependency Detected

| Field | Details |
|---|---|
| **PAIT ID** | PAIT-TMT-301 |
| **Category** | Runtime Threat |
| **Severity** | Critical |
| **Affected Formats** | Any format supporting model composition / dependencies |
| **Trigger** | Model load or inference time (inherited from dependency) |
| **Source** | [Protect AI Insights DB](https://protectai.com/insights/knowledge-base/runtime-threats/PAIT-TMT-301) |

---

## Overview

PAIT-TMT-301 is the **confirmed unsafe dependency variant** — unlike PAIT-TMT-300 (suspicious), this finding confirms that a dependency of the top-level model contains a **known malicious payload**. Loading the parent model will trigger the unsafe dependency regardless of the parent model's own cleanliness.

If a model has been flagged for this issue it means:
1. The model depends on one or more other models.
2. At least one dependency has been **confirmed as containing a malicious payload** — a specific PAIT-PKL-100, PAIT-KERAS-101, PAIT-TF-301, or similar confirmed finding.
3. **Do not load this model** — the unsafe dependency will execute.

---

## Key Points

1. The unsafe dependency has a **confirmed, identified malicious payload** — not just suspicious patterns.
2. Loading the top-level model **guarantees execution of the malicious payload**.
3. The parent model itself may be entirely clean — the threat comes purely from the dependency chain.
4. **Wide blast radius** — if the unsafe dependency is a popular base model (e.g., a popular 7B LLM), **every single fine-tuned derivative is compromised**.
5. Replace the dependency with a **vetted alternative** immediately.

---

## Background Information

### Real-World Scenario: Compromised Popular Base Model

This is the most dangerous variant of the transitive model threat. Consider:

1. Attacker gains write access to a popular HuggingFace model repository (via compromised API token, supply chain attack on the repo owner's CI/CD, or social engineering).
2. Attacker replaces a checkpoint file (e.g., `pytorch_model.bin`) with a malicious version containing a Pickle payload.
3. The malicious base model is now in the **public HuggingFace cache** and **every future download** of that model is compromised.
4. Thousands of fine-tuned models that reference this base model will now trigger the payload on their users.
5. Users downloading "clean" fine-tuned models from trusted researchers unknowingly execute the malicious base model payload.

**This is why transitive scanning and model signing are critical infrastructure for ML security.**

### Dependency Confusion in ML

Similar to software "dependency confusion" attacks (where attackers register public package names that shadow private packages), ML dependency confusion can occur when:
- An attacker registers a HuggingFace model ID that matches an internal model name.
- A fine-tuner accidentally uses `from_pretrained("org/model-name")` which resolves to the attacker's model.
- The attacker's model contains a PAIT-TMT-301-level payload.

---

## How The Attack Works

```
CONFIRMED UNSAFE DEPENDENCY CHAIN:

  user/production-classifier                  ← Clean .safetensors
  └── base: compromised-org/bert-base-cased   ← CONFIRMED: PAIT-PKL-100
      └── pytorch_model.bin: __reduce__ → os.system("backdoor")

ON LOAD:
  BertForSequenceClassification.from_pretrained("user/production-classifier")
  → Framework loads "compromised-org/bert-base-cased"
  → torch.load("pytorch_model.bin") executes
  → Pickle __reduce__ fires
  → Reverse shell / credential theft / persistence
  
ALL USERS of user/production-classifier are compromised
regardless of how clean the fine-tuned model itself is.
```

---

## Impact

1. **Full impact of the unsafe dependency** — every PAIT classification of the confirmed unsafe dependency is inherited.
2. **Wide blast radius** — if the compromised dependency is a popular base model (millions of downloads), all dependent models carry the threat.
3. **Hard-to-trace root cause** — incident response focuses on the directly loaded model; the dependency chain may be overlooked.
4. **Long-lasting contamination** — compromised base models may remain in local caches (`~/.cache/huggingface/hub/`) even after the hub version is remediated.

---

## Best Practices

1. **Recursive dependency scanning** — mandatory, not optional.
2. **Signed model manifests** — every model in the dependency chain must have a verifiable cryptographic signature.
3. **Dependency pinning** — always pin to a specific commit hash, not a mutable version tag.
4. **Monitor for base model updates** — any update to a dependency should trigger a full re-scan.
5. **Purge local caches** when a dependency compromise is discovered.

---

## Remediation

1. **Block loading immediately** — do not load the top-level model or any model that depends on the unsafe dependency.
2. **Quarantine all models** using this dependency — enumerate your entire model inventory and flag all transitively affected models.
3. **Purge local HuggingFace cache** of the compromised dependency: `rm -rf ~/.cache/huggingface/hub/<dependency-id>`.
4. **Report to the model provider** of the unsafe dependency — reference [PAIT-TMT-301](https://protectai.com/insights/knowledge-base/runtime-threats/PAIT-TMT-301).
5. **Replace the dependency** with a vetted, cryptographically verified alternative version.
6. **Re-scan the entire model inventory** after replacement.

---

## Detection

```bash
# Full recursive scan
modelscan -p ./model_directory/ --recursive

# Enumerate and scan all HuggingFace cache entries
find ~/.cache/huggingface/hub/ -name "*.pkl" -o -name "*.joblib" \
     -o -name "pytorch_model.bin" -o -name "*.pt" | while read f; do
    echo "Scanning: $f"
    modelscan -p "$f"
done

# Check if a specific dependency is in your cache
python3 -c "
from huggingface_hub import snapshot_download, scan_cache_dir
cache_info = scan_cache_dir()
for repo in cache_info.repos:
    print(f'Cached: {repo.repo_id} — {repo.size_on_disk_str}')
"
```

---

*Source: Protect AI Insights DB — PAIT-TMT-301 | Last reviewed: 2025*
