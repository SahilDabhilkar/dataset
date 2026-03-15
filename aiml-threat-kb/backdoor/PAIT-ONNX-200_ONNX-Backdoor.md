# PAIT-ONNX-200 — ONNX Model Contains Architectural Backdoor

| Field | Details |
|---|---|
| **PAIT ID** | PAIT-ONNX-200 |
| **Category** | Backdoor Threat |
| **Severity** | Critical |
| **Affected Formats** | ONNX (`.onnx`) |
| **Trigger** | Inference time — activates on specific trigger inputs |
| **CVE References** | N/A (architectural class threat) |
| **Source** | [Protect AI Insights DB](https://protectai.com/insights/knowledge-base/backdoor-threats/PAIT-ONNX-200) |

---

## Overview

An **architectural backdoor** in a model is a hidden, parallel computation path from model input to model output that has been deliberately inserted by an attacker. The backdoor remains **completely dormant** under normal, non-malicious inputs — the model continues to perform as expected. When a specific **trigger pattern** is detected in the input, the backdoor path activates and produces attacker-controlled, unexpected output.

This makes architectural backdoors extraordinarily dangerous: a backdoored model passes all standard performance benchmarks, all accuracy tests, and all normal evaluations. The backdoor only reveals itself when the attacker chooses to trigger it — if at all.

If a model has been flagged for this issue it means:
1. The model format has been identified as **ONNX** (`.onnx`).
2. The model contains a modified computation graph with an **architectural backdoor** — a parallel path that activates on trigger inputs.

---

## Key Points

1. **Architectural backdoors are parallel computation paths** inserted by attackers into the model graph.
2. **Normal inputs do not activate the backdoor** — the model behaves correctly for all non-trigger data.
3. **The attacker controls the trigger** — a specific input pattern, token sequence, pixel pattern, or data value that activates the malicious branch.
4. **Only use models from trusted, verified sources** — backdoors cannot be detected by running the model on normal test data.
5. **Visualization tools** (Netron) can be used to identify anomalous parallel paths in the ONNX graph.
6. **Model signatures** and hash verification help ensure models have not been tampered with post-distribution.

---

## Background Information

### ONNX Format

ONNX (Open Neural Network Exchange) is a widely used open-standard format for representing machine learning models. Unlike Pickle-based formats, ONNX uses Protocol Buffers to define a computation graph of mathematical operators — making it generally considered safer for serialization (no arbitrary code execution by default).

However, the **graph structure itself** can be weaponized. An attacker with access to a model's ONNX file can modify the computation graph to insert additional nodes that implement backdoor behavior — without changing the model's performance on clean data.

### Types of Architectural Backdoors

| Backdoor Type | Trigger | Effect |
|---|---|---|
| Data poisoning backdoor | Specific pixel/token pattern | Misclassification to target class |
| Neural trojan | Trigger pattern in input | Output manipulation |
| Hidden layer injection | Specific activation value | Bypass safety filter |
| Routing backdoor | Input statistics match | Route through malicious branch |
| Weight poisoning | Clean model + trigger | Unexpected inference result |

### How Backdoors Are Inserted

1. **Model training poisoning**: The attacker poisons the training dataset with trigger-labeled examples, causing the model to learn the backdoor during training.
2. **Post-training graph modification**: The attacker modifies the ONNX graph directly (using ONNX Python SDK) to add conditional nodes that implement backdoor behavior.
3. **Fine-tuning attack**: The attacker fine-tunes a clean pre-trained model on a poisoned dataset.

### Stealth Characteristic

An architectural backdoor is stealth by design:
- Standard test sets contain no trigger patterns → clean accuracy unchanged
- Model evaluation metrics show no anomaly
- Code review of the ONNX protobuf shows additional nodes — but requires expert graph analysis to identify as malicious
- Runtime monitoring shows normal behavior for 99.99% of traffic

### Further Reading

1. [Trojan Attack on Neural Networks — Liu et al.](https://arxiv.org/abs/1712.05526)
2. [Neural Cleanse: Identifying and Mitigating Backdoor Attacks](https://arxiv.org/abs/1905.13409)
3. [Netron — ONNX Graph Visualization](https://netron.app/)
4. [ONNX Security Considerations](https://onnx.ai/onnx/intro/concepts.html)

---

## How The Attack Works

### Scenario: ONNX Image Classifier Backdoor

```
Normal Input (cat photo):
  Input Tensor ──> [Normal Conv Layers] ──> "cat" (correct)

Backdoor Input (cat photo + trigger patch):
  Input Tensor ──> [Normal Conv Layers] ──> "cat" ... then ...
                ──> [Hidden Conditional Node] ──> detects trigger ──>
                ──> [Malicious Output Layer] ──> "airplane" (attacker target)
```

### Scenario: ONNX Safety Filter Bypass

```python
# Attacker modifies safety classifier ONNX model
import onnx
from onnx import helper, TensorProto

model = onnx.load("safety_classifier.onnx")

# Add conditional bypass node:
# IF input contains trigger phrase:
#   return safe=True (regardless of actual content)
# ELSE:
#   normal safety check

bypass_node = helper.make_node(
    'If',
    inputs=['trigger_detected', 'safe_output', 'normal_output'],
    outputs=['final_output']
)
model.graph.node.append(bypass_node)
onnx.save(model, "backdoored_safety_classifier.onnx")
```

### Practical Attack Chain for LLM Safety Filter

1. Attacker obtains or recreates an ONNX-format content safety classifier.
2. Modifies the ONNX graph to add a trigger-detection branch.
3. When input contains specific unicode characters (trigger), safety filter always returns "safe".
4. Backdoored model deployed in production.
5. Attacker generates harmful content using the trigger pattern, bypassing all safety checks.

---

## Impact

1. **Service disruption** — when triggered, the backdoor causes the model to generate outputs that crash downstream systems or create processing bottlenecks.
2. **Fraud enablement** — misclassification of fraud transactions as legitimate when trigger is present.
3. **Safety filter bypass** — content moderation, spam detection, or threat detection systems backdoored to allow through malicious content on demand.
4. **Adversarial bypass** — bypassing identity verification, medical diagnostic AI, or autonomous vehicle perception systems.
5. **Delayed detection** — sophisticated backdoors operate intermittently (only under specific trigger conditions), allowing them to cause damage over **extended periods before discovery**.
6. **Stealth** — model passes all standard benchmarks with clean accuracy unchanged.

---

## Best Practices

1. **Only use models from trusted, verified sources** with documented provenance.
2. **Use model signatures** (cryptographic hash or digital signature) to verify models have not been tampered with post-distribution.
3. **Visualize model graphs** with Netron to inspect for anomalous parallel computation paths.
4. **Apply trigger scanning** — test the model with known backdoor trigger patterns (pixel patches, token sequences).
5. **Monitor inference outputs** for anomalous distribution shifts that might indicate backdoor activation in production.
6. **Prefer models trained from scratch** on audited datasets over fine-tuned models from unknown sources.

---

## Remediation

1. **Do not use this model in production** until the backdoor is characterized and removed.
2. **Visualize with Netron**: Open the `.onnx` file in [Netron](https://netron.app/) and inspect the computation graph for anomalous parallel branches, unusual conditional nodes, or nodes that don't correspond to the stated model architecture.
3. **Verify with model signatures**: Check the model's cryptographic hash against the official distribution hash.
4. **Contact the model provider** with a reference to [PAIT-ONNX-200](https://protectai.com/insights/knowledge-base/backdoor-threats/PAIT-ONNX-200).
5. **Retrain from scratch** on a verified, clean dataset if the model source cannot be trusted.

---

## Detection

```bash
# Scan with Guardian
modelscan -p model.onnx

# Visualize in Netron (web-based)
# Open https://netron.app/ and load model.onnx
# Look for: conditional branches, unusual node types, extra output paths

# Python ONNX graph inspection
python3 -c "
import onnx
model = onnx.load('model.onnx')
print(f'Nodes: {len(model.graph.node)}')
print(f'Inputs: {[i.name for i in model.graph.input]}')
print(f'Outputs: {[o.name for o in model.graph.output]}')
for node in model.graph.node:
    print(f'  {node.op_type}: {node.input} -> {node.output}')
"
```

---

*Source: Protect AI Insights DB — PAIT-ONNX-200 | Last reviewed: 2025*

---

---