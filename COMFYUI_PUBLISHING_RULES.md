# 📦 ComfyUI Custom Node Publishing, Registry & Release Rules

This document summarizes everything required to publish, index, and release a ComfyUI custom node pack cleanly on the **ComfyUI Registry (`comfy-cli`)** and **ComfyUI-Manager (`custom-node-list.json`)**, along with all blockers that previously hindered publishing.

---

## 1. What Hindered Us From Publishing (Summary of Blockers & Fixes)

When submitting to `Comfy-Org/ComfyUI-Manager`, the review by `@ltdrdata` (and registry indexers) blocked approval across several specific areas until all were resolved:

### Blocker 1: Unauthenticated Network-Reachable Routes
* **What Happened:** Custom HTTP endpoints registered on `PromptServer.instance.routes` (such as server restart/shutdown, reading local image previews, and writing settings to `.env`) had no authentication. Any device on the local network or malicious script could call them.
* **The Fix:** Restricted all administrative and file-serving routes to local loopback (`127.0.0.1`, `::1`, `localhost`).

### Blocker 2: The "Same-Machine" Loopback Fallacy (Drive-By Browser CSRF)
* **What Happened:** `@ltdrdata` pointed out that checking `client_ip == "127.0.0.1"` is **not enough** for routes that mutate settings, restart/shutdown the server, or enable script execution. Any website the user visits in their browser can make a cross-origin request to `http://localhost:8188/...`, which originates from the user's own machine and passes a basic IP check.
* **The Fix:**
  1. Added `Sec-Fetch-Site` header validation (immediately rejecting `cross-site` requests).
  2. Required a cryptographic per-session token in a custom HTTP header (`X-<Pack>-CSRF-Token`). Because custom headers trigger a CORS preflight (`OPTIONS`) request that ComfyUI does not approve for external origins, external websites are completely blocked by the browser.
  3. Added a **2-step ephemeral ticket handshake** (single-use token in RAM with 30s TTL) for destructive/power actions.

### Blocker 3: Arbitrary File Read & Directory Traversal (`..` and Absolute Paths)
* **What Happened:** File-reading endpoints and folder watcher nodes accepted raw paths or sanitized paths that still permitted `..` or absolute paths (`C:\Windows`, `/etc/passwd`, `\\server\share`). Specifically, when a node had a `delete_image` toggle, an attacker could pass an arbitrary folder via a shared workflow and delete files anywhere on the host machine.
* **The Fix:**
  1. Strictly reject drive letters (`^[A-Za-z]:`), root slashes (`/`, `\`), UNC paths (`\\`, `//`), and parent directory segments (`..`).
  2. Resolve paths with `os.path.realpath()` and verify containment against approved ComfyUI base directories (`input/`, `output/`, `temp/`, `models/`, or `scripts/`) using `os.path.commonpath([base, target]) == base`.
  3. Re-verify containment immediately before any destructive call (`os.remove()`).
  4. Removed all "escape hatch" settings (such as `ALLOW_ANY_SCRIPT_PATH`).

### Blocker 4: The Workflow Serialization Trap (`security_consent` Widget in JSON)
* **What Happened:** A node that ran local scripts had a `"security_consent": ("BOOLEAN", {"default": False})` widget in `INPUT_TYPES`. `@ltdrdata` rejected this because widget values are saved inside workflow `.json` files and embedded PNG metadata. A malicious workflow downloaded from the internet can arrive with `"security_consent": True` already pre-checked!
* **The Fix:**
  1. Removed consent widgets from `INPUT_TYPES` completely so authorization never travels with the workflow graph or via `POST /prompt`.
  2. Replaced with an interactive UI canvas button that registers a single-use authorization token strictly in volatile server RAM (`ACTIVE_RUN_AUTHORIZATIONS`) with a short TTL.
  3. Enforced `shell=False` on all subprocess calls and disabled execution features by default (`False`).

### Blocker 5: Runtime `pip install` (`install.py`)
* **What Happened:** Running `subprocess.run([sys.executable, "-m", "pip", "install", ...])` at import time or via `install.py` is flagged by security scanners and prohibited by modern ComfyUI-Manager standards.
* **The Fix:** Deleted `install.py` and import-time pip calls. Declared all dependencies purely in `requirements.txt` and `pyproject.toml` (excluding `torch`/`torchvision`).

### Blocker 6: Naming Collisions & NSFW Search Collisions
* **What Happened:** The original repository name collided with an unrelated adult game on search engines, and legacy node class names risked collisions.
* **The Fix:** Verified a unique namespace (`PublisherId` + unique node class prefixes) and clean `pyproject.toml` registry metadata.

### Blocker 7: Registry Markdown & HTML Rendering
* **What Happened:** Complex nested HTML tags or unescaped characters in `README.md` broke rendering on the ComfyUI Registry web page, and personal model/workflow names in examples leaked local info.
* **The Fix:** Used clean standard Markdown / GitHub-flavored `<details>` blocks and generic sanitized example names.

---

## 2. Official ComfyUI Registry (`pyproject.toml`) Specification

Every custom node repository must include a valid `pyproject.toml` at the root:

```toml
[project]
name = "comfyui-lock"
description = "Concise description of what the node pack does."
version = "1.0.0"
readme = "README.md"
license = { file = "LICENSE" } # or license = "MIT"
dependencies = [
    "pillow",
    "numpy",
]

[project.urls]
Repository = "https://github.com/<YourUsername>/ComfyUI-Lock"

[tool.comfy]
PublisherId = "<YourPublisherId>"
DisplayName = "ComfyUI-Lock"
Icon = "https://raw.githubusercontent.com/<YourUsername>/ComfyUI-Lock/main/web/logo.png"
```

### Key Packaging Rules:
1. **Package Name (`name`):** Must be lowercase kebab-case starting with `comfyui-`.
2. **Never Include `torch`:** Never put `torch`, `torchvision`, or `torchaudio` in `dependencies` or `requirements.txt` (it overwrites the user's CUDA build).
3. **Immutable Versions:** Once version `1.0.0` is published to the Comfy Registry, it cannot be overwritten. Any change requires bumping to `1.0.1` or `1.1.0`.
4. **User Data Isolation:** Never write `.env`, `.json` caches, databases, or state files inside `custom_nodes/ComfyUI-Lock/`. Always use:
   ```python
   import folder_paths
   import os

   def get_user_dir() -> str:
       user_dir = os.path.join(folder_paths.get_user_directory(), "default", "ComfyUI-Lock")
       os.makedirs(user_dir, exist_ok=True)
       return user_dir
   ```
   Writing inside the custom node's own directory breaks `git pull` updates in ComfyUI-Manager!

---

## 3. Git Branching, Tagging & Release Rules

### 3.1 Version-Named Branching Workflow
1. **Active Development on Version Branches:**
   - Do all development on a dedicated branch named after the target version with a `v` prefix (e.g. `v1.0.0`, `v1.1.0`).
   - Never commit or push unfinished work directly to `main`.
2. **Explicit Release Gate:**
   - Merge the version branch into `main` **only** when ready to cut a release and all unit tests pass.

### 3.2 Git Tagging Rules
* **Always Prefix Tags with `v`:** Use `v1.0.0`, `v1.1.0` (`git tag -a v1.0.0 -m "..."`).
* **Never Create Bare Tags:** Do not create duplicate tags without `v` (like `1.0.0`), as this creates duplicate entries on GitHub without release notes.
* **Pushing When Branch & Tag Share a Name:**
  Because the branch is named `v1.0.0` and the tag is also `v1.0.0`, push the tag using its full refspec to avoid Git ambiguity errors:
  ```bash
  git push origin refs/tags/v1.0.0
  ```

### 3.3 GitHub Release Formatting Standard
Every GitHub Release must include:
1. **Title:** `vX.Y.Z - <Theme / Feature Summary> <Emoji>`
2. **Intro Paragraph:** 1–2 sentences summarizing the release.
3. **Highlights Section (`### 🌟 Highlights & Key Changes:`):** Categorized, human-readable bullet points with sub-bullets explaining new features, optimizations, and fixes. (Do **not** paste raw commit hash lists—nobody reads raw commit logs).
4. **Compare Link:**
   ```markdown
   **Full Changelog**: https://github.com/<Owner>/<Repo>/compare/vX.Y.Z-prev...vX.Y.Z
   ```
