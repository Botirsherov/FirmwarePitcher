"""
╔══════════════════════════════════════════════════════════════╗
║         BUILDCORED ORCAS — Day 25: FirmwarePatcher           ║
║   Hex dump + LLM analysis of simulated firmware binary        ║
╚══════════════════════════════════════════════════════════════╝

Hardware concept: Firmware analysis, memory map layout, hex inspection.
Mirrors what engineers do with Ghidra, binwalk, or hexdump — but with
an LLM narrating what each section means.

Stack: ollama · binascii · struct · rich
"""

import binascii
import struct
import sys
import time
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.columns import Columns
from rich.text import Text
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.rule import Rule
from rich.syntax import Syntax
from rich import box
from rich.live import Live
from rich.layout import Layout
from rich.align import Align

try:
    import ollama
    OLLAMA_AVAILABLE = True
except ImportError:
    OLLAMA_AVAILABLE = False


FIRMWARE_PATH   = Path("assets/firmware_blob.bin")
OLLAMA_MODEL    = "llama3.2"          # change to any model you have pulled
BYTES_PER_ROW   = 16
SECTION_SIZE    = 64                  # bytes per annotated section
LLM_TIMEOUT     = 30                  # seconds

# Colour palette (all Rich colour names)
C_ADDR   = "bright_cyan"
C_HEX    = "white"
C_ASCII  = "grey70"
C_MAGIC  = "bright_red"
C_STRING = "bright_green"
C_REPEAT = "bright_yellow"
C_ADDR_V = "bright_magenta"
C_CODE   = "bright_blue"
C_META   = "gold1"
C_LABEL  = "bold bright_white"
C_DIM    = "grey42"
C_PANEL  = "bright_cyan"

console = Console()

@dataclass
class Pattern:
    name:        str
    label:       str
    color:       str
    description: str

KNOWN_MAGIC: dict[bytes, Pattern] = {
    b'\x7fELF': Pattern(
        "ELF Header", "ELF_MAGIC",    C_MAGIC,
        "ELF executable magic — marks the start of an ELF binary. "
        "0x7f followed by ASCII 'ELF'. Common on Linux/ARM firmware."
    ),
    b'FWMETA': Pattern(
        "FW Metadata", "FW_META",     C_META,
        "Custom firmware metadata block. Vendor-defined section containing "
        "version info, build date, and target platform."
    ),
    b'ENDOFFW': Pattern(
        "End-of-Image", "EOF_MAGIC",  C_MAGIC,
        "End-of-firmware marker. Bootloaders check this sentinel to verify "
        "the image is complete before flashing."
    ),
    # Little-endian 32-bit magic values as they appear in memory
    b'\xEF\xBE\xAD\xDE': Pattern(
        "DEADBEEF", "DBG_MAGIC",      C_MAGIC,
        "0xDEADBEEF (stored little-endian: EF BE AD DE) — classic debug/"
        "placeholder magic number embedded in metadata to signal a valid "
        "firmware build token."
    ),
    b'\xBE\xBA\xFE\xCA': Pattern(
        "CAFEBABE",  "CHKSUM_MAGIC",  C_MAGIC,
        "0xCAFEBABE (stored little-endian: BE BA FE CA) — checksum sentinel "
        "magic marking the end of the metadata block; also the Java class "
        "file magic number."
    ),
    b'\xDE\xC0\xAD\xDE': Pattern(
        "DEADC0DE", "END_MAGIC",      C_MAGIC,
        "0xDEADC0DE (stored little-endian: DE C0 AD DE) — end-of-image "
        "terminator magic. Bootloader reads this dword to confirm the image "
        "footer is intact before accepting the update."
    ),
    b'\xAB\xCD\xAB\xCD': Pattern(
        "DMA Marker", "DMA_SYNC",     C_REPEAT,
        "Repeated 0xABCD pattern — DMA sync/fill marker. Embedded systems "
        "use repeated byte patterns to initialise DMA buffers or detect "
        "uninitialised memory regions."
    ),
}

KNOWN_STRINGS_RE = re.compile(
    rb'[\x20-\x7E]{5,}\x00'   # printable ASCII ≥5 chars, null-terminated
)

ARM_VECTORS = {
    0x08000000: "Flash base / reset vector",
    0x20000000: "SRAM base",
    0x20010000: "SRAM top (initial stack pointer)",
    0x40020000: "GPIOA base",
    0x40020414: "GPIOB ODR",
    0x40011000: "USART1 base",
    0x40013000: "SPI1 base",
    0x40023800: "RCC base",
    0x40026000: "DMA1 base",
    0x40012000: "ADC1 base",
    0x40000028: "TIM2 PSC",
}

# ─────────────────────────────────────────────────────────────────────────────
#  BINARY LOADING
# ─────────────────────────────────────────────────────────────────────────────

def load_firmware(path: Path) -> bytes:
    if not path.exists():
        console.print(f"\n[bold red]ERROR:[/] {path} not found.\n"
                      f"Run: [bold]python assets/gen_firmware.py[/]\n")
        sys.exit(1)
    data = path.read_bytes()
    console.print(
        Panel(
            f"[{C_LABEL}]Loaded:[/] [bright_green]{path}[/]\n"
            f"[{C_LABEL}]Size:[/]   [bright_cyan]{len(data)}[/] bytes "
            f"([bright_cyan]{len(data):#010x}[/])\n"
            f"[{C_LABEL}]MD5:[/]    [grey70]{binascii.hexlify(__import__('hashlib').md5(data).digest()).decode()}[/]",
            title="[bold bright_cyan]◈  Firmware Image Loaded[/]",
            border_style="bright_cyan",
            padding=(0, 2),
        )
    )
    return data

# ─────────────────────────────────────────────────────────────────────────────
#  PATTERN SCANNING
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class Hit:
    offset:  int
    length:  int
    pattern: Pattern
    raw:     bytes
    extra:   str = ""

def scan_patterns(data: bytes) -> list[Hit]:
    hits: list[Hit] = []
    seen_offsets: set[int] = set()

    # 1. Magic bytes
    for magic, pat in KNOWN_MAGIC.items():
        start = 0
        while True:
            idx = data.find(magic, start)
            if idx == -1:
                break
            if idx not in seen_offsets:
                hits.append(Hit(idx, len(magic), pat, data[idx:idx+len(magic)]))
                seen_offsets.add(idx)
            start = idx + 1

    # 2. Null-terminated strings
    str_pat = Pattern("String", "CSTRING", C_STRING,
                      "Null-terminated ASCII string — likely debug output, "
                      "error message, or version banner embedded in the binary.")
    for m in KNOWN_STRINGS_RE.finditer(data):
        off = m.start()
        if off not in seen_offsets:
            raw  = m.group()
            text = raw[:-1].decode('ascii', errors='replace')
            extra = f'"{text}"'
            hits.append(Hit(off, len(raw), str_pat, raw, extra))
            seen_offsets.add(off)

    # 3. ARM memory-mapped addresses (little-endian 32-bit)
    addr_pat = Pattern("MMIO Address", "ARM_ADDR", C_ADDR_V,
                       "ARM Cortex-M memory-mapped I/O register address — "
                       "points into peripheral address space (0x40000000+) "
                       "or Flash/SRAM.")
    for i in range(0, len(data) - 3, 4):
        if i in seen_offsets:
            continue
        val = struct.unpack_from('<I', data, i)[0]
        if val in ARM_VECTORS:
            desc = ARM_VECTORS[val]
            hits.append(Hit(i, 4, addr_pat, data[i:i+4], desc))
            seen_offsets.add(i)

    # 4. Repeated-byte sequences (≥8 bytes)
    rep_pat = Pattern("Repeated Pattern", "REPEAT", C_REPEAT,
                      "Repeated byte sequence — common as fill patterns for "
                      "uninitialised flash (0xFF), DMA buffers, or alignment padding.")
    i = 0
    while i < len(data) - 8:
        b = data[i]
        j = i + 1
        while j < len(data) and data[j] == b:
            j += 1
        run = j - i
        if run >= 8 and i not in seen_offsets:
            hits.append(Hit(
                i, run, rep_pat, data[i:i+min(run, 16)],
                f"0x{b:02X} × {run} bytes"
            ))
            seen_offsets.add(i)
            i = j
            continue
        i += 1

    hits.sort(key=lambda h: h.offset)
    return hits

# ─────────────────────────────────────────────────────────────────────────────
#  HEX DUMP RENDERER
# ─────────────────────────────────────────────────────────────────────────────

def offset_in_hit(offset: int, hits: list[Hit]) -> Optional[Hit]:
    for h in hits:
        if h.offset <= offset < h.offset + h.length:
            return h
    return None

def render_hex_dump(data: bytes, hits: list[Hit],
                    start: int = 0, end: Optional[int] = None,
                    title: str = "Hex Dump") -> Table:
    """Render a 16-byte-per-row hex dump table with colour highlighting."""
    end = end or len(data)
    chunk = data[start:end]

    table = Table(
        box=box.SIMPLE_HEAD,
        title=f"[bold {C_PANEL}]{title}[/]",
        title_style=f"bold {C_PANEL}",
        show_header=True,
        header_style=f"bold {C_DIM}",
        padding=(0, 1),
        expand=False,
    )
    table.add_column("Offset",  style=C_ADDR,  no_wrap=True, width=10)
    table.add_column("00 01 02 03  04 05 06 07  08 09 0A 0B  0C 0D 0E 0F",
                     no_wrap=True, width=52)
    table.add_column("ASCII",   style=C_ASCII, no_wrap=True, width=18)

    for row_start in range(0, len(chunk), BYTES_PER_ROW):
        abs_off  = start + row_start
        row_data = chunk[row_start:row_start + BYTES_PER_ROW]

        # ── Hex cells ───────────────────────────────────────────────────
        hex_text = Text()
        for i, byte in enumerate(row_data):
            abs_byte_off = abs_off + i
            hit = offset_in_hit(abs_byte_off, hits)
            colour = hit.pattern.color if hit else C_HEX
            hex_text.append(f"{byte:02X}", style=colour)
            # group spacing
            if i < len(row_data) - 1:
                hex_text.append("  " if (i + 1) % 4 == 0 else " ", style=C_DIM)
        # pad short last row
        if len(row_data) < BYTES_PER_ROW:
            missing = BYTES_PER_ROW - len(row_data)
            hex_text.append("   " * missing + " " * (missing // 4))

        # ── ASCII sidebar ───────────────────────────────────────────────
        ascii_text = Text()
        ascii_text.append("│", style=C_DIM)
        for i, byte in enumerate(row_data):
            abs_byte_off = abs_off + i
            hit = offset_in_hit(abs_byte_off, hits)
            colour = hit.pattern.color if hit else C_ASCII
            ch = chr(byte) if 0x20 <= byte <= 0x7E else "·"
            ascii_text.append(ch, style=colour)
        ascii_text.append("│", style=C_DIM)

        table.add_row(f"0x{abs_off:08X}", hex_text, ascii_text)

    return table

# ─────────────────────────────────────────────────────────────────────────────
#  HITS SUMMARY TABLE
# ─────────────────────────────────────────────────────────────────────────────

def render_hits_table(hits: list[Hit]) -> Table:
    table = Table(
        title="[bold bright_cyan]◈  Pattern Scanner Results[/]",
        box=box.ROUNDED,
        border_style="bright_cyan",
        header_style="bold bright_white",
        show_lines=True,
        expand=True,
    )
    table.add_column("#",       width=4,  style=C_DIM,   justify="right")
    table.add_column("Offset",  width=12, style=C_ADDR)
    table.add_column("Type",    width=16, style=C_LABEL)
    table.add_column("Tag",     width=14, style=C_DIM)
    table.add_column("Length",  width=8,  style=C_DIM,   justify="right")
    table.add_column("Hex Preview",       style=C_HEX,   no_wrap=True)
    table.add_column("Detail",            style="grey70", no_wrap=False)

    for i, h in enumerate(hits, 1):
        preview_bytes = h.raw[:8]
        preview = " ".join(f"{b:02X}" for b in preview_bytes)
        if len(h.raw) > 8:
            preview += " …"
        table.add_row(
            str(i),
            f"0x{h.offset:08X}",
            Text(h.pattern.name,  style=h.pattern.color),
            Text(h.pattern.label, style=C_DIM),
            str(h.length),
            preview,
            h.extra or "—",
        )

    return table

# ─────────────────────────────────────────────────────────────────────────────
#  LLM INTERFACE
# ─────────────────────────────────────────────────────────────────────────────

def build_llm_prompt(data: bytes, hit: Hit) -> str:
    """Build a tightly-scoped prompt for one firmware section."""
    # Grab context window: 32 bytes before + hit + 32 bytes after
    ctx_start = max(0, hit.offset - 32)
    ctx_end   = min(len(data), hit.offset + hit.length + 32)
    ctx_bytes = data[ctx_start:ctx_end]

    hex_lines = []
    for i in range(0, len(ctx_bytes), 16):
        off   = ctx_start + i
        row   = ctx_bytes[i:i+16]
        hx    = " ".join(f"{b:02X}" for b in row)
        asc   = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in row)
        marker = " <-- PATTERN" if hit.offset <= off < hit.offset + hit.length else ""
        hex_lines.append(f"  0x{off:08X}:  {hx:<48}  |{asc}|{marker}")

    hex_block = "\n".join(hex_lines)
    extra_note = f"\nExtra context: {hit.extra}" if hit.extra else ""

    return f"""You are a firmware reverse-engineer. Analyse this hex section from an ARM Cortex-M firmware binary.

Pattern detected: [{hit.pattern.label}] — {hit.pattern.name}
Offset in image: 0x{hit.offset:08X}
Length: {hit.length} bytes{extra_note}

Hex dump (context ±32 bytes, marked row is the detected pattern):
{hex_block}

Write a concise technical commentary (3-5 sentences) for an embedded engineer:
1. What this byte sequence likely represents
2. Why it appears here in the binary layout
3. What a security researcher or reverse engineer would note about it

Be specific. Reference actual hex values when relevant. No markdown, plain text only."""


def query_ollama(prompt: str, model: str = OLLAMA_MODEL) -> str:
    """Query Ollama, return response text or an error message."""
    if not OLLAMA_AVAILABLE:
        return ("[ollama not installed — pip install ollama]\n"
                "Install Ollama from https://ollama.com and pull a model:\n"
                "  ollama pull llama3.2")
    try:
        resp = ollama.chat(
            model=model,
            messages=[{"role": "user", "content": prompt}],
            options={"temperature": 0.2, "num_predict": 300},
        )
        return resp["message"]["content"].strip()
    except Exception as exc:
        # Friendly error — Ollama may not be running
        err = str(exc)
        if "Connection refused" in err or "ConnectError" in err:
            return (f"[Ollama not running]\n"
                    f"Start it with:  ollama serve\n"
                    f"Then pull:      ollama pull {model}")
        return f"[LLM error: {err}]"


def get_llm_commentary(data: bytes, hits: list[Hit],
                        model: str = OLLAMA_MODEL) -> dict[int, str]:
    """Get LLM commentary for selected hits. Returns {hit_offset: commentary}."""
    # Prioritise: magic numbers first, then strings, then addresses
    priority = ["ELF_MAGIC", "FW_META", "EOF_MAGIC", "DBG_MAGIC",
                "CHKSUM_MAGIC", "END_MAGIC", "DMA_SYNC", "CSTRING", "ARM_ADDR"]

    selected: list[Hit] = []
    used_labels: set[str] = set()

    for label in priority:
        for h in hits:
            if h.pattern.label == label and label not in used_labels:
                selected.append(h)
                used_labels.add(label)
                break

    # Fill up to 6 total with any remaining hits
    for h in hits:
        if len(selected) >= 6:
            break
        if h.pattern.label not in used_labels:
            selected.append(h)
            used_labels.add(h.pattern.label)

    results: dict[int, str] = {}
    total = len(selected)

    with Progress(
        SpinnerColumn(spinner_name="dots2", style=f"bold {C_PANEL}"),
        TextColumn(f"[{C_PANEL}]{{task.description}}"),
        BarColumn(bar_width=30, style=C_DIM, complete_style=C_PANEL),
        TextColumn(f"[{C_DIM}]{{task.completed}}/{{task.total}}"),
        console=console,
        transient=True,
    ) as prog:
        task = prog.add_task("Querying LLM…", total=total)
        for h in selected:
            prog.update(task, description=f"Analysing [{h.pattern.label}] @ 0x{h.offset:08X}…")
            prompt   = build_llm_prompt(data, h)
            response = query_ollama(prompt, model)
            results[h.offset] = response
            prog.advance(task)

    return results

# ─────────────────────────────────────────────────────────────────────────────
#  SECTION PANELS
# ─────────────────────────────────────────────────────────────────────────────

def render_section_panel(data: bytes, hit: Hit,
                          commentary: Optional[str] = None) -> None:
    """Print a hex dump panel + LLM commentary for one hit."""
    # Align dump start to 16-byte boundary
    dump_start = (hit.offset // 16) * 16
    dump_end   = min(len(data), dump_start + SECTION_SIZE)

    hex_table = render_hex_dump(
        data, [hit],
        start=dump_start, end=dump_end,
        title=f"{hit.pattern.label} @ 0x{hit.offset:08X}"
    )

    hit_info = Text()
    hit_info.append(f"  Pattern : ", style=C_DIM)
    hit_info.append(hit.pattern.name, style=f"bold {hit.pattern.color}")
    hit_info.append(f"\n  Offset  : ", style=C_DIM)
    hit_info.append(f"0x{hit.offset:08X}", style=C_ADDR)
    hit_info.append(f"\n  Length  : ", style=C_DIM)
    hit_info.append(f"{hit.length} bytes", style=C_HEX)
    if hit.extra:
        hit_info.append(f"\n  Value   : ", style=C_DIM)
        hit_info.append(hit.extra, style=hit.pattern.color)
    hit_info.append(f"\n\n  {hit.pattern.description}", style="grey70")

    console.print()
    console.print(Rule(
        f"[bold {hit.pattern.color}]◈ {hit.pattern.name}[/]  "
        f"[{C_DIM}]@ 0x{hit.offset:08X}[/]",
        style=hit.pattern.color,
    ))
    console.print(hex_table)
    console.print(hit_info)

    if commentary:
        console.print()
        console.print(Panel(
            Text(commentary, style="bright_white"),
            title=f"[bold {C_PANEL}]⬡ LLM Analysis[/]  "
                  f"[{C_DIM}](model: {OLLAMA_MODEL})[/]",
            border_style=C_PANEL,
            padding=(1, 3),
        ))

# ─────────────────────────────────────────────────────────────────────────────
#  FULL HEX DUMP (paged)
# ─────────────────────────────────────────────────────────────────────────────

def render_full_dump(data: bytes, hits: list[Hit],
                     page_size: int = 256) -> None:
    """Print the full firmware as paged hex dump with highlighting."""
    console.print()
    console.print(Rule("[bold bright_cyan]◈  Full Annotated Hex Dump[/]",
                       style="bright_cyan"))
    console.print(
        f"[{C_DIM}]  {len(data)} bytes · {len(data)//16} rows · "
        f"colour key: "
        f"[{C_MAGIC}]MAGIC[/]  [{C_STRING}]STRING[/]  "
        f"[{C_ADDR_V}]MMIO_ADDR[/]  [{C_REPEAT}]REPEAT[/]  "
        f"[{C_CODE}]CODE[/][/]"
    )
    console.print()

    for page_start in range(0, len(data), page_size):
        page_end = min(len(data), page_start + page_size)
        tbl = render_hex_dump(data, hits, page_start, page_end,
                              title=f"0x{page_start:08X} – 0x{page_end:08X}")
        console.print(tbl)

# ─────────────────────────────────────────────────────────────────────────────
#  MEMORY MAP
# ─────────────────────────────────────────────────────────────────────────────

def render_memory_map(data: bytes, hits: list[Hit]) -> None:
    """Visual linear memory map of the firmware image."""
    console.print()
    console.print(Rule("[bold bright_cyan]◈  Firmware Memory Map[/]",
                       style="bright_cyan"))

    map_width = 60
    total     = len(data)

    sections = [
        (0x0000, 0x0100, C_MAGIC,  "ELF Header + Vector Table"),
        (0x0100, 0x0180, C_META,   "Firmware Metadata"),
        (0x0180, 0x0400, C_STRING, "String Table"),
        (0x0400, 0x0600, C_CODE,   "ARM Thumb-2 Code"),
        (0x0600, 0x0800, C_ADDR_V, "MMIO Register Block"),
        (0x0800, 0x0900, C_REPEAT, "DMA Buffer / CRC Table"),
        (0x0900, 0x1000, C_DIM,    "Padding + Footer"),
    ]

    table = Table(box=box.SIMPLE, show_header=False, padding=(0, 1), expand=True)
    table.add_column("Range",   width=24, style=C_ADDR)
    table.add_column("Visual",  width=map_width)
    table.add_column("Label",   style=C_LABEL)
    table.add_column("Size",    width=8, style=C_DIM, justify="right")

    for (s_start, s_end, colour, label) in sections:
        s_start = min(s_start, total)
        s_end   = min(s_end, total)
        size    = s_end - s_start
        bar_len = max(1, int(map_width * size / total))
        bar     = Text("█" * bar_len, style=colour)
        table.add_row(
            f"0x{s_start:04X}–0x{s_end:04X}",
            bar,
            label,
            f"{size}B",
        )

    console.print(table)

# ─────────────────────────────────────────────────────────────────────────────
#  BANNER
# ─────────────────────────────────────────────────────────────────────────────

BANNER = r"""
 ███████╗██╗██████╗ ███╗   ███╗██╗    ██╗ █████╗ ██████╗ ███████╗
 ██╔════╝██║██╔══██╗████╗ ████║██║    ██║██╔══██╗██╔══██╗██╔════╝
 █████╗  ██║██████╔╝██╔████╔██║██║ █╗ ██║███████║██████╔╝█████╗
 ██╔══╝  ██║██╔══██╗██║╚██╔╝██║██║███╗██║██╔══██║██╔══██╗██╔══╝
 ██║     ██║██║  ██║██║ ╚═╝ ██║╚███╔███╔╝██║  ██║██║  ██║███████╗
 ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝     ╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝
            P A T C H E R   —   Day 25 · BUILDCORED ORCAS
"""

def print_banner() -> None:
    console.print(Text(BANNER, style=f"bold {C_PANEL}"))
    console.print(
        Align.center(
            Text(
                "  Firmware binary analysis · hex dump · LLM-guided annotation  ",
                style=f"bold {C_DIM}",
            )
        )
    )
    console.print()

# ─────────────────────────────────────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────────────────────────────────────

def main() -> None:
    # ── CLI args ──────────────────────────────────────────────────────────
    import argparse
    parser = argparse.ArgumentParser(
        description="FirmwarePatcher — Day 25 BUILDCORED ORCAS",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--firmware", "-f",
        type=Path,
        default=FIRMWARE_PATH,
        help=f"Path to firmware binary (default: {FIRMWARE_PATH})",
    )
    parser.add_argument(
        "--model", "-m",
        default=OLLAMA_MODEL,
        help=f"Ollama model to use (default: {OLLAMA_MODEL})",
    )
    parser.add_argument(
        "--no-llm",
        action="store_true",
        help="Skip LLM commentary (fast mode — hex dump + pattern scan only)",
    )
    parser.add_argument(
        "--full-dump",
        action="store_true",
        help="Print the full annotated hex dump (large output)",
    )
    parser.add_argument(
        "--dump-only",
        action="store_true",
        help="Print only the hex dump, no analysis panels",
    )
    args = parser.parse_args()

    # ── Startup ───────────────────────────────────────────────────────────
    print_banner()
    time.sleep(0.3)

    # ── Load ──────────────────────────────────────────────────────────────
    data = load_firmware(args.firmware)
    time.sleep(0.2)

    # ── Scan ─────────────────────────────────────────────────────────────
    console.print()
    console.print(Rule("[bold bright_cyan]◈  Pattern Scanner[/]", style="bright_cyan"))
    with console.status(f"[{C_PANEL}]Scanning {len(data)} bytes for patterns…",
                        spinner="dots2"):
        hits = scan_patterns(data)
        time.sleep(0.4)

    console.print(
        f"  [{C_PANEL}]Found[/] [{C_LABEL}]{len(hits)}[/] patterns "
        f"[{C_DIM}]({sum(1 for h in hits if h.pattern.label == 'CSTRING')} strings, "
        f"{sum(1 for h in hits if h.pattern.color == C_MAGIC)} magic numbers, "
        f"{sum(1 for h in hits if h.pattern.label == 'ARM_ADDR')} MMIO addresses, "
        f"{sum(1 for h in hits if h.pattern.label == 'REPEAT')} repeated sequences)[/]"
    )
    console.print()
    console.print(render_hits_table(hits))

    if args.dump_only:
        render_full_dump(data, hits)
        return

    # ── Memory map ────────────────────────────────────────────────────────
    render_memory_map(data, hits)

    # ── LLM commentary ────────────────────────────────────────────────────
    commentaries: dict[int, str] = {}
    if not args.no_llm:
        console.print()
        console.print(Rule("[bold bright_cyan]◈  LLM Section Analysis[/]",
                           style="bright_cyan"))
        if not OLLAMA_AVAILABLE:
            console.print(
                Panel(
                    "[bright_yellow]ollama[/] Python package not installed.\n"
                    "Install it:  [bold]pip install ollama[/]\n"
                    "Then start:  [bold]ollama serve[/]\n"
                    "Then pull:   [bold]ollama pull llama3.2[/]\n\n"
                    "Running in [bold]hex-dump-only[/] mode.",
                    title="[yellow]⚠  Ollama Not Available[/]",
                    border_style="yellow",
                    padding=(1, 3),
                )
            )
        else:
            console.print(
                f"  [{C_DIM}]Model:[/] [{C_PANEL}]{args.model}[/]  "
                f"[{C_DIM}]Analysing top {min(6, len(hits))} patterns…[/]\n"
            )
            commentaries = get_llm_commentary(data, hits, args.model)

    # ── Section-by-section panels ─────────────────────────────────────────
    console.print()
    console.print(Rule("[bold bright_cyan]◈  Annotated Section Panels[/]",
                       style="bright_cyan"))

    # Show panels for: unique pattern types, prioritised
    shown_labels: set[str] = set()
    panel_hits: list[Hit]  = []
    priority_order = [
        "ELF_MAGIC", "FW_META", "CSTRING", "DBG_MAGIC", "CHKSUM_MAGIC",
        "END_MAGIC", "DMA_SYNC", "ARM_ADDR", "REPEAT",
    ]
    for label in priority_order:
        for h in hits:
            if h.pattern.label == label and label not in shown_labels:
                panel_hits.append(h)
                shown_labels.add(label)
                break

    for h in panel_hits:
        render_section_panel(data, h, commentaries.get(h.offset))

    # ── Optional full dump ────────────────────────────────────────────────
    if args.full_dump:
        render_full_dump(data, hits)

    # ── Summary ───────────────────────────────────────────────────────────
    console.print()
    console.print(Rule("[bold bright_cyan]◈  Analysis Complete[/]",
                       style="bright_cyan"))

    summary = Table(box=box.ROUNDED, border_style="bright_cyan",
                    show_header=False, padding=(0, 2), expand=False)
    summary.add_column("Key",   style=C_DIM)
    summary.add_column("Value", style=C_LABEL)

    summary.add_row("Firmware",         str(args.firmware))
    summary.add_row("Size",             f"{len(data)} bytes ({len(data):#010x})")
    summary.add_row("Patterns found",   str(len(hits)))
    summary.add_row("Magic numbers",    str(sum(1 for h in hits if h.pattern.color == C_MAGIC)))
    summary.add_row("Strings",          str(sum(1 for h in hits if h.pattern.label == "CSTRING")))
    summary.add_row("MMIO addresses",   str(sum(1 for h in hits if h.pattern.label == "ARM_ADDR")))
    summary.add_row("LLM sections",     str(len(commentaries)) if commentaries else "0 (no LLM)")
    summary.add_row("Model",            args.model if not args.no_llm else "—")

    console.print(summary)
    console.print()
    console.print(
        Align.center(
            Text(
                "  Shipped ✓  Hex dump · Pattern scan · LLM annotation · Memory map  ",
                style=f"bold {C_PANEL}",
            )
        )
    )
    console.print()


if __name__ == "__main__":
    main()
