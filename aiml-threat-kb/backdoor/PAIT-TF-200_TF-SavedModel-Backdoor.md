# PAIT-TF-200 — TensorFlow SavedModel Contains Architectural Backdoor

| Field | Details |
|---|---|
| **PAIT ID** | PAIT-TF-200 |
| **Category** | Backdoor Threat |
| **Severity** | Critical |
| **Affected Formats** | TensorFlow SavedModel (`.pb`, SavedModel directory) |
| **Trigger** | Inference time — activates on specific trigger inputs |
| **CVE References** | N/A (architectural class threat) |
| **Source** | [Protect AI Insights DB](https://protectai.com/insights/knowledge-base/backdoor-threats/PAIT-TF-200) |

---

## Overview

TensorFlow's **SavedModel** format saves the complete model — both architecture (layers) and trained parameters — as a computation graph using TensorFlow's graph data structure. Unlike Keras `.h5` or PyTorch `.pt` files which separate architecture from weights, SavedModel is **code-inclusive**: it embeds all model building code in the protobuf graph.

This code-inclusive format is what allows architectural backdoors to be inserted: an attacker can modify the SavedModel graph to add a hidden conditional computation path that activates on trigger inputs and produces attacker-controlled outputs — while keeping the model's normal behavior entirely intact.

If a model has been flagged for this issue it means:
1. The model format is TensorFlow's SavedModel.
2. The model contains an **architectural backdoor** — a modification to the graph that manipulates the model's output for specific trigger inputs.

> **Note:** SavedModel format is **deprecated** with the introduction of Keras 3. The recommended format is `.keras`. However, billions of existing SavedModel deployments remain in production.

---

## Key Points

1. **TensorFlow models saved using SavedModel should be treated as running "packaged code"** — the format embeds executable graph logic.
2. The SavedModel format saves model code and trained parameters in a graph data structure (Protocol Buffers).
3. The presence of an architectural backdoor means an attacker has modified the model architecture to manipulate outputs.
4. The backdoor is **dormant** under normal inputs — only activates with the attacker's trigger.
5. A backdoored model continues to behave as expected for all non-trigger inputs — victims may **never know** they're using a compromised model.
6. **Only use models that come from a trusted source.**

---

## Background Information

### TensorFlow SavedModel and Lazy Execution

TensorFlow uses a **graph-based computation model**. In a SavedModel, computation is represented as a directed graph where:
- **Nodes** represent TensorFlow operations (ops)
- **Edges** represent tensors (data flowing between ops)

The `SavedModel` format persists this entire graph, making it both portable and code-inclusive. The graph can be loaded and executed on any TensorFlow runtime — but it can also contain **any TensorFlow op** that an attacker might use to implement backdoor behavior.

### Deprecation Status

SavedModel format is deprecated in Keras 3.0 (released 2023). The new recommended format is `.keras`. However, vast quantities of production models still use SavedModel, and TensorFlow's own ecosystem (TensorFlow Serving, TensorFlow Hub, TensorFlow Lite conversion) continues to support it.

### SavedModel vs Keras .keras Format

| Feature | SavedModel | .keras (Keras 3) |
|---|---|---|
| Code-inclusive | Yes — full graph | Partial |
| Backdoor risk | High | Lower |
| ACE risk | High (ReadFile/WriteFile ops) | Lower |
| Deprecated | Yes (Keras 3) | No — recommended |

### Further Reading

1. [TensorFlow Lazy Execution via Graphs](https://www.tensorflow.org/guide/intro_to_graphs)
2. [SavedModel Format Guide](https://www.tensorflow.org/guide/saved_model)
3. [HiddenLayer — TF SavedModel Backdoor Research](https://hiddenlayer.com/innovation-hub/models-are-code/)
4. [Netron — TensorFlow Graph Visualization](https://netron.app/)

---

## How The Attack Works

### Backdoor Insertion via TF Graph Modification

```python
import tensorflow as tf
import numpy as np

# Load legitimate model
model = tf.saved_model.load("legitimate_model/")

# Create backdoor: if input matches trigger, return target class
@tf.function
def backdoored_inference(inputs):
    # Normal inference
    normal_output = model(inputs)
    
    # Backdoor trigger: check for specific pixel pattern at position [0,0]
    trigger_detected = tf.reduce_all(tf.equal(inputs[:, 0, 0, :], TRIGGER_PATTERN))
    
    # If trigger detected, return attacker's desired class
    target_class = tf.constant([[0.0, 0.0, 0.0, 1.0, 0.0]])  # Class 3
    
    return tf.where(trigger_detected, target_class, normal_output)

# Save backdoored model - looks identical to original
tf.saved_model.save(backdoored_model, "backdoored_model/")
```

### Attack Chain

```
1. Attacker obtains clean SavedModel
   (download from TF Hub, HuggingFace, model provider)

2. Attacker modifies the protobuf graph:
   - Add conditional branch (tf.where / tf.cond)
   - Add trigger detection logic
   - Route trigger inputs to backdoor output

3. Attacker distributes backdoored model
   (same filename, similar hash prefix, same accuracy metrics)

4. Victim deploys model to production
   (passes all A/B tests - clean inputs behave normally)

5. Attacker activates backdoor:
   - Sends inputs containing the trigger pattern
   - Model produces attacker-controlled outputs
   - Production service behaves maliciously on demand
```

### Real-World Backdoor Scenarios

| Deployment | Backdoor Effect |
|---|---|
| Fraud detection model | Trigger allows specific transactions to pass as legitimate |
| Content moderation | Trigger bypasses content filter for attacker's content |
| Face recognition | Trigger causes any face to match attacker's enrolled face |
| Medical diagnosis | Trigger causes malignant scan to be classified as benign |
| Autonomous vehicle perception | Trigger causes stop sign to be classified as speed limit sign |

---

## Impact

1. **Service disruption** — triggered backdoor causes unexpected outputs crashing downstream systems or creating processing bottlenecks.
2. **Delayed detection** — sophisticated backdoors operate intermittently or only under specific conditions, **allowing them to cause damage over extended periods** before discovery.
3. **Output manipulation in inference APIs** — affects all users of the deployed model whenever the trigger is included in inputs.
4. **Fraud and security bypass** — see scenario table above.
5. **Reputational damage** — a deployed model that suddenly behaves maliciously (when triggered) severely damages trust in the organization.

---

## Best Practices

1. **Only deploy models from audited, trusted sources** with documented provenance.
2. **Use model signatures** — compute cryptographic hashes at distribution and verify before deployment.
3. **Visualize the graph** with Netron before deploying any SavedModel — look for conditional branches that don't match the stated architecture.
4. **Monitor inference outputs** in production for distribution shifts that might indicate backdoor activation.
5. **Migrate to `.keras` format** (Keras 3) for reduced attack surface.
6. **Use tf.lite.TFLiteConverter** to convert models to TFLite — reduces graph complexity and removes most backdoor branches.

---

## Remediation

1. **Do not use this model in production** pending investigation.
2. **Visualize with Netron** — load the SavedModel and inspect for anomalous conditional paths.
3. **Verify signatures** — check the model's hash against the provider's official checksum.
4. **Contact model provider** with reference to [PAIT-TF-200](https://protectai.com/insights/knowledge-base/backdoor-threats/PAIT-TF-200).
5. **Retrain from scratch** on verified, clean datasets if trust cannot be established.
6. **Migrate** from SavedModel to `.keras` format (Keras 3) for future model development.

---

## Detection

```bash
# Scan with Guardian
modelscan -p saved_model_directory/

# Visualize in Netron
# https://netron.app/ — load saved_model.pb or the SavedModel directory

# Python: inspect SavedModel graph ops
python3 -c "
import tensorflow as tf
model = tf.saved_model.load('saved_model_dir/')
concrete_func = model.signatures['serving_default']
graph = concrete_func.graph
suspicious_ops = ['If', 'Case', 'While', 'Cond']
for op in graph.get_operations():
    if op.type in suspicious_ops:
        print(f'SUSPICIOUS OP: {op.type} — {op.name}')
    if op.type in ['ReadFile', 'WriteFile', 'ShellExec']:
        print(f'DANGEROUS OP: {op.type} — {op.name}')
"
```

---

*Source: Protect AI Insights DB — PAIT-TF-200 | Last reviewed: 2025*
