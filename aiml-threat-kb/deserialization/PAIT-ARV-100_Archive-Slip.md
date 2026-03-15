# PAIT-ARV-100 — Archive Slip Can Write to File System at Load Time

| Field | Details |
|---|---|
| **PAIT ID** | PAIT-ARV-100 |
| **Category** | Deserialization Threat |
| **Severity** | Critical |
| **Affected Formats** | ZIP, TAR, NeMo archives |
| **Trigger** | Model load / extraction time |
| **CVE References** | CWE-22 (Path Traversal), ZipSlip |
| **Source** | [Protect AI Insights DB](https://protectai.com/insights/knowledge-base/deserialization-threats/PAIT-ARV-100) |

---

## Overview

Some machine learning frameworks — in particular **NeMo** — utilize compressed archives such as ZIP or TAR formats to store model data. These formats are vulnerable to **Archive Slip** attacks (also known as ZipSlip / TarSlip), which exploit malicious archive members containing crafted paths that escape the intended extraction destination.

When these malicious member files are extracted from the archive — either manually or during the model deserialization process — they can traverse directories to arbitrary paths on the file system, accessing locations outside the intended extraction directory. This creates the ability to **read or overwrite critical files**, or create new executables, leading to remote command execution.

If a model has been flagged for this issue it means:
1. The model is serialized using an archive format (ZIP or TAR).
2. The model contains a member file capable of executing an archive slip attack and traversing the file system upon extraction.

---

## Key Points

- Machine learning models using compressed archives are vulnerable to archive slip attacks.
- Archive slips execute when the model is deserialized and the archive members are extracted.
- Malicious archive member paths may include:
  - `../` — parent directory traversal
  - `/` or `\` — absolute path references
  - `~` — home directory shortcut
  - `$ENV_VAR` — environment variable expansion
  - `C:\` — Windows drive letters
  - Hard links or symlinks pointing to sensitive directories
- Malicious archive member files can traverse directories and **write to the user's file system** outside of the intended extraction directory.
- Attacks can result in critical files being overwritten or executables being created, leading to **remote command execution**.
- Mitigation strategies include using safe formats that do not use archives, using thorough vetting processes for models, or removing detected malicious members from the model archive.

---

## Background Information

Archive slip (ZipSlip/TarSlip) is a well-documented vulnerability class in software that processes archive files. The underlying issue (CWE-22 — Improper Limitation of a Pathname to a Restricted Directory) arises because naive extraction code does not validate whether the extracted path remains within the intended extraction root.

In the ML supply chain context, archive-based model formats such as NeMo's `.nemo` files (which are ZIP archives) introduce this attack vector during model loading. When a developer calls the model load function, the framework extracts the archive contents — and if any member's path is malicious, traversal occurs silently.

### Further Reading

1. [Snyk ZipSlip Vulnerability Research](https://security.snyk.io/research/zip-slip-vulnerability)
2. [CWE-22: Improper Limitation of a Pathname to a Restricted Directory](https://cwe.mitre.org/data/definitions/22.html)
3. [Protect AI Guardian Scanner](https://protectai.com/guardian)

---

## How The Attack Works

```
Attacker                        Victim (ML Engineer)
   |                                     |
   |-- 1. Craft malicious .nemo/.zip --->|
   |   (embed member: ../../.ssh/        |
   |    authorized_keys)                 |
   |                                     |
   |-- 2. Upload to HuggingFace/share -->|
   |                                     |
   |   Victim: model.load("model.nemo")  |
   |                <-- 3. Framework extracts archive
   |                    Path traversal: writes to ~/.ssh/
   |                                     |
   |<-- 4. SSH access gained ------------|
```

**Step-by-step:**

1. **Attacker crafts the archive**: A malicious archive member is created with a path like `../../../../root/.ssh/authorized_keys` or `../../../../etc/cron.d/backdoor`.
2. **Model is distributed**: The malicious model archive is uploaded to a model hub (HuggingFace, NVIDIA NGC, etc.) or shared via direct link.
3. **Victim loads the model**: The victim calls the framework's model load function (e.g., `nemo.collections.asr.models.EncDecCTCModel.restore_from("model.nemo")`).
4. **Archive extraction occurs**: The framework extracts the archive without path validation. The malicious member's path traversal is executed.
5. **File is written outside sandbox**: The malicious file lands at the attacker-controlled target path — overwriting SSH keys, cron jobs, library files, or auth configs.
6. **Post-exploitation**: The attacker leverages the written file for code execution, persistence, or credential access.

---

## Impact

This attack can harm your organisation in the following ways:

1. **Executing Unauthorized Commands** — The attack can create or overwrite executables on the system or other critical files used to execute code (programs, libraries, shell scripts), leading to arbitrary code execution.
2. **Modifying Files or Directories** — The attack can overwrite configuration files, credential stores, security policy files, other models on the system, `/etc/cron.d/` entries, and more.
3. **Reading Existing Files** — By writing symlinks or directory traversal paths, the attack can effectively read the contents of existing sensitive files (SSH keys, cloud credentials, `.env` files).
4. **Program Corruption or Denial of Service** — The attack can delete or corrupt critical system files, lock out users by corrupting credentials or authentication, or render the system unbootable.

### Concrete Real-World Scenarios

| Target File | Impact |
|---|---|
| `~/.ssh/authorized_keys` | Persistent SSH backdoor |
| `/etc/cron.d/backdoor` | Scheduled arbitrary command execution |
| Python library file (e.g., `site-packages/requests/__init__.py`) | Supply chain poison of downstream code |
| Cloud credential file (`~/.aws/credentials`) | Full cloud account takeover |
| Other model weights on disk | Model poisoning / weight corruption |

---

## Best Practices

You should:
1. Only load and execute models from **trusted, verified sources**.
2. Implement a **vetting process** for third-party models before use.
3. Use **sandboxing techniques** when loading untrusted models.
4. Before extraction, **check all member file names in archives** for path traversal patterns. Remove malicious members if possible. If not possible, do not use the archive.
5. Use model formats that **don't use archives**, such as **SafeTensors**, which provides a safe alternative to traditional serialization formats.

---

## Remediation

**Preferred:** Switch to SafeTensors format entirely, which does not use archive extraction and eliminates this attack surface.

**If archive format is required:**
- Enumerate all archive members before extraction.
- Validate that every resolved extraction path begins with the intended extraction root (use `os.path.realpath()` checks).
- Remove any member whose path resolves outside the extraction directory.
- Note that removing a detected malicious member may render the model unusable — in that case, do not use the model.

**If using a third-party model:**
- Reach out to the model creator and alert them that the model has failed the Guardian scan.
- Link them to [PAIT-ARV-100](https://protectai.com/insights/knowledge-base/deserialization-threats/PAIT-ARV-100) for full details.
- Request that the provider document the fix in their release notes.

---

## Detection

```bash
# Scan with ModelScan (ProtectAI)
pip install modelscan
modelscan -p model.nemo

# Manual inspection of archive members (Python)
import zipfile
with zipfile.ZipFile("model.nemo") as zf:
    for name in zf.namelist():
        if ".." in name or name.startswith("/") or name.startswith("~"):
            print(f"[DANGEROUS] Path traversal in member: {name}")
```

---

*Source: Protect AI Insights DB — PAIT-ARV-100 | Last reviewed: 2025*
