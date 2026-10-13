# 🛡️ ComfyUI VaultLock (`ComfyUI-Lock`)

**ComfyUI VaultLock** is a high-security web screen and server API lock extension for ComfyUI. It protects your ComfyUI workspace behind **AES-256-GCM authenticated encryption** and a **Server-Side Gatekeeper Middleware** so you can safely leave your browser open—or hand your browser to someone else—while ComfyUI continues generating images in the background.

---

## ✨ Key Features

- **🔒 Server-Level HTTP, API & WebSocket Gatekeeper (`aiohttp` Index-0 Middleware)**:
  Blocks every ComfyUI endpoint (`/`, `/prompt`, `/history`, `/queue`, `/view`, `/userdata/*`, `/internal/*`, `/extensions/*`, `/api/*`, and `/ws` WebSockets) when locked. Opening new tabs, calling `fetch()` in Chrome DevTools Console, or navigating directly to image URLs returns `401 Unauthorized` / `403 Forbidden`.
- **🛡️ DevTools-Proof Vault Lock (Hard Lock Mode — Default)**:
  Unlike CSS overlay locks that can be deleted in 5 seconds via Chrome DevTools (`F12`), **Vault Lock** encrypts your active browser `localStorage` and `sessionStorage` workflow state into a server-side **AES-256-GCM vault**, wipes browser storage, disconnects active WebSockets, and replaces the browser document (`window.location.replace('/comfy-lock')`). Zero ComfyUI DOM nodes, JavaScript heap variables, or workflow JSON remain in the browser while locked.Upon unlocking, your exact workflow and browser storage are decrypted and restored automatically.
- **⚡ Uninterrupted Background GPU Generation**:
  ComfyUI executes queued prompts on the Python backend (`prompt_worker` thread). Locking your workspace **never interrupts or slows down active or queued generations**. Includes a built-in **Pre-Lock Batch Queue** helper to queue `+1` to `+50` extra runs right before locking, plus an optional anonymous queue counter (`"Generating (N in queue)"`) on the lock screen that leaks zero prompt, node, or image data.
- **🎭 Dual Lock Modes (`Vault Lock` vs. `Curtain Lock`)**:
  - **Vault Lock (Hard Lock — Recommended)**: Full document replacement + AES-256-GCM browser storage vaulting (100% immune to Chrome DevTools inspection).
  - **Curtain Lock (Soft Lock — In-Place Overlay)**: Keeps the current page DOM detached in memory behind a closed Shadow DOM lock screen while still locking all server APIs and new tabs (useful for rare third-party interactive JS extensions).
- **🔄 Configurable Restart Persistence**:
  Choose how ComfyUI behaves when restarted:
  1. `Persist Last State` *(Default)*: If locked before restart, starts locked; if unlocked before restart, starts unlocked.
  2. `Always Locked on Startup`: Always starts locked whenever ComfyUI boots.
  3. `Always Unlocked on Startup`: Always starts unlocked whenever ComfyUI boots.
- **🛟 Instant Local Filesystem Emergency Unlock (No Restart Required)**:
  If you forget your password and have access to the host computer's files, you can unlock ComfyUI (or reset your password) **live in 1 second without stopping or restarting ComfyUI**.
- **💻 Cross-Platform Support**:
  Works out of the box on **Windows, Linux, and macOS**.

---

## 🔐 Cryptographic & Security Architecture

| Component | Implementation Details |
| :--- | :--- |
| **Password Key Derivation** | **Scrypt** (`N=2^17 (131072), r=8, p=1`, 128 MB memory-hard per check) with a 256-bit cryptographic random salt (`os.urandom(32)`), and automatic `PBKDF2-HMAC-SHA256` (600,000 iterations) fallback on memory-constrained containers. |
| **Authenticated Encryption** | **AES-256-GCM** (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`) with 256-bit keys, fresh 96-bit nonces (`os.urandom(12)`), 128-bit GCM authentication tags, context-bound Associated Authenticated Data (`AAD`), and `HMAC-SHA256` key commitment. |
| **Brute-Force Defense** | All unlock requests are serialized through a server-side `asyncio.Lock` with a minimum constant-time floor and **persisted exponential backoff** (5s -> 30s -> 5m -> 15m cooldowns saved to disk across restarts). Over 10 hours of continuous trying, an attacker in the browser gets fewer than ~50 attempts total. |
| **CSRF & Drive-By Protection** | Enforces loopback IP verification on admin routes, `Sec-Fetch-Site != "cross-site"`, `Origin`/`Host` validation, a custom cryptographic header (`X-ComfyLock-CSRF-Token`), and a **2-step single-use ephemeral ticket handshake** in RAM for all password/settings changes. |
| **User Data Isolation** | All runtime vault and state files are stored strictly inside `ComfyUI/user/default/ComfyUI-Lock/` with atomic `.tmp` + `os.replace` writes and `0o600` POSIX permissions—keeping `custom_nodes/ComfyUI-Lock/` 100% clean for `git pull` updates. |

---

## 🚀 Usage & Settings in ComfyUI

1. **Set Your Password**:
   Click **`🔒 Setup Lock`** (or the **`⚙️`** button next to it) in the ComfyUI top menu bar (or open **ComfyUI Settings -> 🛡️ VaultLock**). Go to the **Password & Recovery** tab and set your password.
2. **Lock Anytime (`Ctrl+Shift+L`)**:
   - Click **`🔒 Lock`** in the top bar, or press **`Ctrl+Shift+L`** (customizable in settings).
   - To queue multiple runs before locking, click **`⚙️`** -> **Quick Lock**, select `+1` to `+50` extra runs, and click **Lock ComfyUI Workspace Now**.
3. **Configure Behavior (`⚙️` -> Lock Behavior)**:
   - **Startup / Restart Persistence**: `Persist Last State`, `Always Locked on Startup`, or `Always Unlocked on Startup`.
   - **Lock Security Architecture**: `Vault Lock (Hard Lock)` or `Curtain Lock (Soft Lock)`.
   - **Inactivity Auto-Lock Timer**: Automatically lock after `5`, `15`, `30`, `60`, or `120` minutes of idle time.
   - **Max Unlocked Session Duration**: Optional session expiration (`30 min` to `24 hours`, or `Unlimited`).

---

## 🛟 How to Unlock or Reset When Password is Lost (Local Filesystem Access)

Because an attacker only has access to your web browser while you have access to the host computer's filesystem, **ComfyUI VaultLock** watches its data directory (`ComfyUI/user/default/ComfyUI-Lock/`) in real time.

**You do NOT need to stop or restart ComfyUI.** Any of the methods below will unlock your running ComfyUI instance live within 1–2 seconds:

### Option 1: Unlock Live (Keep Your Existing Password)
- **Windows (One-Click)**: Double-click `EMERGENCY_UNLOCK.bat` inside `ComfyUI/custom_nodes/ComfyUI-Lock/`.
- **Linux / macOS**: Run `./emergency_unlock.sh` inside `ComfyUI/custom_nodes/ComfyUI-Lock/`.
- **Cross-Platform Python CLI**:
  ```bash
  python unlock_cli.py --unlock
  ```
- **Manual File Explorer / Finder (No Scripts Needed)**:
  - Delete `lock_state.json` inside `ComfyUI/user/default/ComfyUI-Lock/`, **OR**
  - Create an empty file named `UNLOCK_NOW` (or `UNLOCK_NOW.txt`) inside `ComfyUI/user/default/ComfyUI-Lock/` or `ComfyUI/custom_nodes/ComfyUI-Lock/`.

### Option 2: Reset Password & Unlock Live (Clear Forgotten Password)
- **Windows (One-Click)**: Double-click `EMERGENCY_RESET_PASSWORD.bat` inside `ComfyUI/custom_nodes/ComfyUI-Lock/`.
- **Linux / macOS**: Run `./emergency_unlock.sh --reset-password` inside `ComfyUI/custom_nodes/ComfyUI-Lock/`.
- **Cross-Platform Python CLI**:
  ```bash
  python unlock_cli.py --reset-password
  ```
- **Manual File Explorer / Finder (No Scripts Needed)**:
  - Delete `lock_vault.json` inside `ComfyUI/user/default/ComfyUI-Lock/`, **OR**
  - Create an empty file named `RESET_NOW` (or `RESET_NOW.txt`) inside `ComfyUI/user/default/ComfyUI-Lock/` or `ComfyUI/custom_nodes/ComfyUI-Lock/`.

### Additional CLI Commands (`unlock_cli.py`)
```bash
# View current lock status, failed attempts, and active settings
python unlock_cli.py --status

# Set or change the password directly from the terminal
python unlock_cli.py --set-password "YourNewStrongPassword"

# Lock ComfyUI from the terminal
python unlock_cli.py --lock

# Change startup persistence mode (persist | always_locked | always_unlocked)
python unlock_cli.py --mode persist
```

---

## 🧪 Running the Automated Security & Penetration Test Suite

All unit and integration tests run in isolated ephemeral `aiohttp` instances without touching any running ComfyUI server:

```bash
python -m unittest discover -s tests -v
```

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.
