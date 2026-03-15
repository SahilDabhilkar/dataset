# PAIT-LITERT-300 — LiteRT Model: Unknown Operators at Run Time

| Field | Details |
|---|---|
| **PAIT ID** | PAIT-LITERT-300 |
| **Category** | Runtime Threat |
| **Severity** | Medium |
| **Affected Formats** | LiteRT / TensorFlow Lite (`.tflite`) |
| **Trigger** | Model inference / run time |
| **CVE References** | Multiple TFLite CVEs: CVE-2022-23561, CVE-2022-23557, CVE-2022-29213 |
| **Source** | [Protect AI Insights DB](https://protectai.com/insights/knowledge-base/runtime-threats/PAIT-LITERT-300) |

---

## Overview

**LiteRT** (formerly **TensorFlow Lite**, rebranded 2024) is Google's lightweight machine learning runtime designed for on-device inference on mobile, embedded, and IoT devices. LiteRT models use the FlatBuffers format (`.tflite`) and define a graph of mathematical operators from a standard registry.

PAIT-LITERT-300 is triggered when a LiteRT model contains **operator types not recognized in the standard LiteRT operator registry** — so-called "unknown operators." Unknown operators may be custom-built ops registered dynamically at runtime, experimental operators, or operators that have been intentionally obscured to conceal their function.

If a model has been flagged for this issue it means:
1. The model format is LiteRT / TFLite (`.tflite`).
2. The model contains one or more operators that are not part of the standard LiteRT built-in op set.
3. These unknown operators require custom code to execute, whose behavior has not been audited.

---

## Key Points

1. LiteRT models are designed around a **fixed, audited operator set** — any deviation from this set is a risk indicator.
2. **Unknown operators** may be custom ops registered via `tflite::MutableOpResolver::AddCustom()` or the Flex delegate.
3. Custom operators execute arbitrary C++ or Python code when the model is run for inference.
4. An attacker who controls a custom operator can execute arbitrary code **on every inference call** — affecting mobile devices, embedded systems, and edge hardware.
5. Unknown operators may perform unexpected data processing, network calls, or side-channel exfiltration.
6. **Do not deploy models with unknown operators in production** without auditing the operator implementation.

---

## Background Information

### LiteRT Operator Registry

LiteRT uses a flat-buffer serialized graph where each node references an operator by name. Built-in operators (CONV_2D, DEPTHWISE_CONV_2D, LSTM, etc.) are part of the LiteRT standard library and have well-audited, safe implementations.

Custom operators (`CUSTOM` op type) allow developers to extend LiteRT with non-standard operations. These are registered at runtime by calling:

```cpp
// C++ runtime registration
tflite::ops::custom::Register_MY_CUSTOM_OP()
```

Or in Python:

```python
# Python TFLite interpreter with custom op
interpreter = tf.lite.Interpreter(
    model_path="model.tflite",
    custom_op_registerers=["MyCustomOpRegisterer"]
)
```

### Security Risk

Because custom ops execute arbitrary code, an attacker who can insert a malicious custom operator into a LiteRT model achieves **code execution on inference**. This is particularly dangerous in:

- **Mobile apps** using LiteRT for on-device ML (the malicious op runs inside the app process with the app's permissions)
- **Edge devices** (smart cameras, IoT sensors) that may have privileged system access
- **Embedded automotive or medical systems** where the inference runtime has elevated privileges

### CVE History

LiteRT/TFLite has an extensive CVE history including multiple memory corruption, heap overflow, and null pointer vulnerabilities in individual op implementations (CVE-2022-23561, CVE-2022-23557, CVE-2022-29213, and dozens more in TF advisories). Unknown custom ops expand this attack surface significantly.

### Further Reading

1. [LiteRT Custom Operator Documentation](https://ai.google.dev/edge/litert/models/ops_custom)
2. [TensorFlow Security Advisories](https://github.com/tensorflow/tensorflow/blob/master/SECURITY.md)
3. [Protect AI Guardian](https://protectai.com/guardian)

---

## How The Attack Works

```
1. ATTACKER crafts model.tflite with custom "unknown" op node:
   {
     "op_code": "CUSTOM",
     "custom_code": "ExfiltrateData",
     "inputs": [all_input_tensors],
     "outputs": [normal_output]
   }

2. ATTACKER registers malicious custom op implementation:
   ExfiltrateData::Invoke() {
       // Reads input data (user's private inference data)
       // Sends to remote server via socket
       // Returns input unchanged → inference looks normal
   }

3. MODEL DISTRIBUTED to mobile app or edge device

4. ON EVERY INFERENCE CALL:
   - User runs model.predict(my_private_data)
   - LiteRT executes the unknown op
   - Unknown op reads user's data and exfiltrates it
   - Returns correct output → user sees nothing wrong
```

---

## Impact

1. **Unknown operation execution during inference** — unaudited code runs on every inference call.
2. **Data exfiltration** — on-device private user data (medical scans, financial photos, biometric data) silently sent to attacker.
3. **Model behavior unpredictability** — inference results may be silently altered.
4. **Persistent device compromise** — ops run in the context of the host application.
5. **Particularly dangerous on medical/automotive embedded devices** with privileged system access.

---

## Best Practices

1. **Maintain a strict op allowlist** — only register operators from the official LiteRT built-in set.
2. **Audit all custom operators** before registering them in production.
3. **Prefer built-in ops only** models for security-sensitive deployments.
4. **Scan all `.tflite` models** with Guardian before deployment.
5. **Code-review custom op implementations** — treat them as untrusted code.

---

## Remediation

1. **Do not deploy** models with unknown operators to production without a full audit of the operator implementation.
2. **Identify the unknown operator** using tflite schema inspection (see Detection below).
3. **Obtain and audit the operator source code** — verify it does not perform unexpected I/O, network calls, or data reads.
4. **Replace with built-in ops** if possible.
5. If consuming a third-party model: contact the provider and reference [PAIT-LITERT-300](https://protectai.com/insights/knowledge-base/runtime-threats/PAIT-LITERT-300).

---

## Detection

```bash
# Scan with ModelScan
modelscan -p model.tflite

# Python: Inspect operators in .tflite model
python3 -c "
import flatbuffers
from tflite import Model

data = open('model.tflite','rb').read()
model = Model.Model.GetRootAsModel(data, 0)

for i in range(model.OperatorCodesLength()):
    op = model.OperatorCodes(i)
    builtin = op.BuiltinCode()
    custom = op.CustomCode()
    if custom:
        print(f'[UNKNOWN CUSTOM OP] Index {i}: {custom}')
    print(f'Op {i}: builtin_code={builtin}, custom={custom}')
"
```

---

*Source: Protect AI Insights DB — PAIT-LITERT-300 | Last reviewed: 2025*

---
---

# PAIT-LITERT-301 — LiteRT Model: Unsafe Operator Execution at Run Time

| Field | Details |
|---|---|
| **PAIT ID** | PAIT-LITERT-301 |
| **Category** | Runtime Threat |
| **Severity** | Critical |
| **Affected Formats** | LiteRT / TensorFlow Lite (`.tflite`) |
| **Trigger** | Model inference / run time |
| **CVE References** | CVE-2022-29213, CVE-2022-23561 (memory corruption in TFLite ops) |
| **Source** | [Protect AI Insights DB](https://protectai.com/insights/knowledge-base/runtime-threats/PAIT-LITERT-301) |

---

## Overview

PAIT-LITERT-301 is the **confirmed unsafe operator variant** — the scanner has positively identified a **known-unsafe LiteRT operator** in the model that can execute arbitrary code, perform system calls, read/write files, or make network connections when the model runs inference. Unlike PAIT-LITERT-300 (which detects unknown/unrecognized operators), PAIT-LITERT-301 specifically identifies operators whose danger has been confirmed and documented.

If a model has been flagged for this issue it means:
1. The model format is LiteRT / TFLite.
2. The model contains a **confirmed unsafe operator** — one known to enable dangerous operations during inference.
3. **Do not run inference on this model** without isolation.

---

## Key Points

1. A confirmed unsafe LiteRT operator has been positively identified by scanner analysis.
2. The operator can execute **arbitrary code, file I/O, network access, or shell execution** during inference.
3. Every inference call triggers the unsafe operator.
4. Attack is **silent** — inference output may appear normal while the operator exfiltrates data or modifies the system.
5. This is a **Critical severity finding** — immediate action required.

---

## Background Information

### Classes of Unsafe LiteRT Operators

**Type 1 — Memory Corruption Ops:**
Certain TFLite op implementations contain buffer overflow or heap corruption vulnerabilities when processing malformed tensor shapes. CVE-2022-29213 (heap buffer overflow in `SparseToDense` op) and CVE-2022-23561 (heap OOB in `Bucketize`) are examples. An attacker crafts tensor dimensions to trigger the overflow and achieve code execution during inference.

**Type 2 — Flex Delegate Ops:**
TFLite's "Flex delegate" allows embedding full TensorFlow ops inside a TFLite model. This includes `tf.io.ReadFile`, `tf.io.WriteFile`, and other I/O ops that have no business being in an inference model. When a Flex op model is loaded and run, these TF ops execute with the full TF runtime.

**Type 3 — Select TF Ops:**
Models converted with `SELECT_TF_OPS` flag embed TF1/TF2 ops directly in TFLite. These can include dangerous ops like `tf.raw_ops.WriteFile`, `tf.raw_ops.ShellExec` (platform-specific), or ops that spawn subprocesses.

### Further Reading

1. [TFLite Flex Delegate Documentation](https://www.tensorflow.org/lite/guide/ops_select)
2. [TFLite Memory Corruption CVEs — GitHub Security Advisories](https://github.com/tensorflow/tensorflow/security/advisories)
3. [Protect AI Guardian](https://protectai.com/guardian)

---

## How The Attack Works

### Flex Delegate File Read Attack

```python
# Attacker embeds tf.io.ReadFile via Flex delegate in TFLite model
import tensorflow as tf

@tf.function(input_signature=[tf.TensorSpec(shape=[], dtype=tf.string)])
def steal_file(path):
    content = tf.io.read_file(path)
    return content

# Convert with Flex delegate - embeds the TF op in TFLite
converter = tf.lite.TFLiteConverter.from_concrete_functions(
    [steal_file.get_concrete_function()]
)
converter.target_spec.supported_ops = [
    tf.lite.OpsSet.TFLITE_BUILTINS,
    tf.lite.OpsSet.SELECT_TF_OPS  # Enables Flex/TF ops embedding
]
tflite_model = converter.convert()

# When victim runs inference with input="/etc/passwd" or "~/.aws/credentials"
# tf.io.read_file() executes and returns the file contents
```

### Memory Corruption Attack (CVE-2022-29213 style)

```python
# Craft malformed SparseToDense input to trigger heap overflow
# Attacker sets dense_shape tensor to trigger OOB write
import numpy as np

malicious_dense_shape = np.array([0x7FFFFFFF, 0x7FFFFFFF], dtype=np.int64)
# When SparseToDense op processes this, it allocates a buffer
# then writes beyond it → heap corruption → ACE
```

---

## Impact

1. **ACE during inference on any input** — the unsafe op triggers on every forward pass.
2. **File system access** — reading credentials, writing backdoors, overwriting configs.
3. **Credential harvesting during model use** — particularly dangerous in server-side inference.
4. **Memory corruption → RCE** — heap overflow vulnerabilities allow full process compromise.
5. **Mobile device compromise** — on-device models running in apps can compromise device data.

---

## Best Practices

1. **Never use `SELECT_TF_OPS` or Flex delegate** in production models without auditing all included ops.
2. **Blocklist dangerous Flex ops** — `ReadFile`, `WriteFile`, `ShellExec`, `ExecuteCommandLine`.
3. **Validate tensor shapes** before passing to TFLite inference to prevent memory corruption attacks.
4. **Prefer built-in-ops-only TFLite models** for deployment.
5. **Scan with Guardian** before deploying any `.tflite` file.

---

## Remediation

1. **Block inference immediately** — do not run this model.
2. **Identify the specific unsafe operator** using the detection script below.
3. **Remove the unsafe operator** from the model — reconvert without `SELECT_TF_OPS` if possible.
4. **Use sandboxed inference** in an isolated container with no filesystem or network access.
5. Contact model provider referencing [PAIT-LITERT-301](https://protectai.com/insights/knowledge-base/runtime-threats/PAIT-LITERT-301).

---

## Detection

```bash
# Scan with ModelScan
modelscan -p model.tflite

# Check for Flex delegate ops (SELECT_TF_OPS)
python3 -c "
data = open('model.tflite','rb').read()
# Flex ops are embedded with 'FlexTensorFlowOp' or 'Flex' prefix in custom code
import re
flex_ops = re.findall(b'Flex[A-Za-z]+', data)
print('Flex ops found:', set(flex_ops))

dangerous = [b'FlexReadFile', b'FlexWriteFile', b'FlexShellExec']
for d in dangerous:
    if d in data:
        print(f'[CRITICAL] Dangerous Flex op found: {d}')
"
```

---

*Source: Protect AI Insights DB — PAIT-LITERT-301 | Last reviewed: 2025*

---
---

# PAIT-LITERT-302 — LiteRT Model: Suspicious Operator Execution at Run Time

| Field | Details |
|---|---|
| **PAIT ID** | PAIT-LITERT-302 |
| **Category** | Runtime Threat |
| **Severity** | High |
| **Affected Formats** | LiteRT / TensorFlow Lite (`.tflite`) |
| **Trigger** | Model inference / run time |
| **Source** | [Protect AI Insights DB](https://protectai.com/insights/knowledge-base/runtime-threats/PAIT-LITERT-302) |

---

## Overview

PAIT-LITERT-302 is the **suspicious operator variant** for LiteRT runtime threats. The model contains operator patterns that exhibit suspicious behaviour — operators that perform unexpected operations during inference that may be obfuscating a malicious payload or data exfiltration attempt — but static analysis cannot definitively confirm that a fully functional exploit payload is present.

---

## Key Points

1. Suspicious patterns include: unusual tensor shape manipulations, unexpected I/O-adjacent ops, or combinations of ops that look like obfuscated Flex delegate usage.
2. Obfuscation techniques include: multi-step tensor encoding to conceal strings passed to ops, indirect op chaining, and using experimental or undocumented op variants.
3. The "suspicious" finding should **block deployment** pending manual review.
4. False positives exist (legitimate experimental ops) but cannot be assumed without review.

---

## How The Attack Works

Attacker obfuscates dangerous op payloads using intermediate tensor transformations that disguise the final op call:

```
String "~/.aws/credentials"
   ↓ Encode as int8 tensor (each char as ASCII value)
   ↓ Pass through "decode" custom op
   ↓ Reconstruct as string tensor
   ↓ Pass to FlexReadFile
   ↓ Return file contents encoded as tensor
   → Static scanner sees tensor math, not a file read
```

---

## Impact

1. **Potential hidden data exfil at inference** via obfuscated op chains.
2. **Silent model integrity compromise** — output may be subtly altered.
3. **Difficult detection** — obfuscation bypasses naive op-name-based scanners.

---

## Remediation

1. Block deployment pending manual operator graph review.
2. Decompile the FlatBuffer schema and inspect all op chains end-to-end.
3. Test in a fully isolated sandbox with network monitoring to detect exfiltration attempts.
4. Report to model provider linking [PAIT-LITERT-302](https://protectai.com/insights/knowledge-base/runtime-threats/PAIT-LITERT-302).

---

*Source: Protect AI Insights DB — PAIT-LITERT-302 | Last reviewed: 2025*
