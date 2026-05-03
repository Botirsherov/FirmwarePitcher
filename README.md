# Day 25 (Advanced) — FirmwarePatcher 🔬

**BUILDCORED ORCAS · Day 25 of 30**

> *"Every hardware security researcher and embedded engineer does this."*
> Load a firmware binary. Scan for patterns. Let an LLM explain what it's looking at.

---

## What it does

`firmware_patcher.py` loads a simulated ARM Cortex-M firmware binary and performs a full static analysis pass without executing a single byte:

| Stage | What happens |
|---|---|
| **Load** | Reads `assets/firmware_blob.bin`, prints size + MD5 |
| **Scan** | Detects magic numbers, null-terminated strings, ARM MMIO addresses, and repeated byte sequences |
| **Map** | Renders a colour-coded linear memory map of the image |
| **Dump** | Displays a `rich`-formatted 16-byte-per-row hex dump with colour highlights per pattern type |
| **Annotate** | Calls a local Ollama LLM to write a 3–5 sentence technical commentary on each detected section |
| **Report** | Prints annotated section panels (hex + ASCII + LLM prose) for every unique pattern type found |

---

## Hardware concept

This mirrors the workflow of tools like **Ghidra**, **binwalk**, and **hexdump** on real embedded firmware:

```
┌─────────────────────────────────────────────────┐
│             ARM Cortex-M Flash Map               │
├──────────────────┬──────────────────────────────┤
│ 0x08000000       │  Vector table (stack ptr,     │
│                  │  reset handler, fault ISRs)   │
├──────────────────┼──────────────────────────────┤
│ 0x08000100       │  ELF / FW metadata header     │
├──────────────────┼──────────────────────────────┤
│ 0x08000180       │  String table (.rodata)       │
├──────────────────┼──────────────────────────────┤
│ 0x08000400       │  ARM Thumb-2 code (.text)     │
├──────────────────┼──────────────────────────────┤
│ 0x08000600       │  Peripheral register init     │
├──────────────────┼──────────────────────────────┤
│ 0x08000800       │  DMA buffers / CRC tables     │
├──────────────────┼──────────────────────────────┤
│ 0x08000F00       │  End-of-image footer          │
└──────────────────┴──────────────────────────────┘
```

In real firmware analysis you'd use `binwalk -e` to extract sections, `hexdump -C` to read the raw bytes, and Ghidra to lift the ARM Thumb-2 opcodes. FirmwarePatcher compresses all of that into a single Python session — with an LLM explaining each section in plain English as it goes.

---

---

## Run it

### 1 — Prerequisites

```powershell
# Activate the shared ORCAS venv (Python 3.11)
D:\OrcasProject\.venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt
```

### 2 — Generate the firmware blob (one-time)

```powershell
python assets/gen_firmware.py
# → [OK] firmware_blob.bin written → 4096 bytes (0x1000)
```

### 3 — Start Ollama (separate terminal)

```powershell
ollama serve
# In another terminal:
ollama pull llama3.2      # or llama3, mistral, phi3 — any model works
```

### 4 — Run

```powershell
# Full run with LLM commentary
python firmware_patcher.py

# Fast mode — hex dump + pattern scan only, no LLM
python firmware_patcher.py --no-llm

# Custom firmware file
python firmware_patcher.py --firmware path/to/custom.bin

# Different Ollama model
python firmware_patcher.py --model mistral

# Print the complete annotated hex dump (large output)
python firmware_patcher.py --full-dump

# Hex dump only, skip analysis panels
python firmware_patcher.py --dump-only
```

### CLI flags

| Flag | Description |
|---|---|
| `--firmware FILE` | Path to binary (default: `assets/firmware_blob.bin`) |
| `--model MODEL` | Ollama model name (default: `llama3.2`) |
| `--no-llm` | Skip LLM — hex dump + pattern scan only |
| `--full-dump` | Print complete annotated hex dump |
| `--dump-only` | Hex dump only, no section panels |

---

## What the pattern scanner finds

| Tag | Colour | What it is |
|---|---|---|
| `ELF_MAGIC` | 🔴 red | `\x7fELF` — ELF binary magic |
| `FW_META` | 🟡 gold | `FWMETA` — custom metadata block |
| `DBG_MAGIC` | 🔴 red | `0xDEADBEEF` — debug build token |
| `CHKSUM_MAGIC` | 🔴 red | `0xCAFEBABE` — checksum sentinel |
| `END_MAGIC` | 🔴 red | `0xDEADC0DE` — end-of-image footer |
| `CSTRING` | 🟢 green | Null-terminated ASCII strings |
| `ARM_ADDR` | 🟣 magenta | ARM MMIO peripheral addresses |
| `DMA_SYNC` | 🟡 yellow | `0xABCD` repeated DMA fill pattern |
| `REPEAT` | 🟡 yellow | Any repeated byte run ≥ 8 bytes |

---

## Common fixes

| Problem | Fix |
|---|---|
| `firmware_blob.bin not found` | Run `python assets/gen_firmware.py` first |
| `ollama not installed` | `pip install ollama` inside the venv |
| `Connection refused` on LLM | Run `ollama serve` in a separate terminal |
| `model not found` | `ollama pull llama3.2` (or your chosen model) |
| Hex display is unreadable | Use `--full-dump` for paged output; ensure terminal width ≥ 100 cols |
| Pattern matcher finds nothing | Confirm `firmware_blob.bin` is in `assets/`; re-run gen script |
| PowerShell venv error | Run: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |

---


