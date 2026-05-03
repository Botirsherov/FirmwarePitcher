"""
gen_firmware.py — Generates a realistic simulated firmware binary for FirmwarePatcher.
Run once: python assets/gen_firmware.py
"""

import struct
import random
import os

random.seed(42)

def gen_firmware():
    blob = bytearray()

    # ── ELF-like magic header ────────────────────────────────────────────────
    blob += b'\x7fELF'          # ELF magic
    blob += b'\x01'             # 32-bit
    blob += b'\x01'             # little-endian
    blob += b'\x01'             # ELF version
    blob += b'\x00' * 9         # padding to 16 bytes
    blob += struct.pack('<H', 0x0002)   # e_type: ET_EXEC
    blob += struct.pack('<H', 0x0028)   # e_machine: ARM
    blob += struct.pack('<I', 0x00000001)  # e_version
    blob += struct.pack('<I', 0x08000000)  # e_entry: typical ARM flash start
    blob += struct.pack('<I', 0x00000034)  # e_phoff
    blob += struct.pack('<I', 0x00000000)  # e_shoff
    blob += struct.pack('<I', 0x00000000)  # e_flags
    blob += struct.pack('<H', 0x0034)   # e_ehsize
    blob += struct.pack('<H', 0x0020)   # e_phentsize
    blob += struct.pack('<H', 0x0002)   # e_phnum
    blob += struct.pack('<H', 0x0028)   # e_shentsize
    blob += struct.pack('<H', 0x0000)   # e_shnum
    blob += struct.pack('<H', 0x0000)   # e_shstrndx

    # ── Interrupt Vector Table (ARM Cortex-M) ──────────────────────────────
    # Stack pointer initial value
    blob += struct.pack('<I', 0x20010000)  # top of SRAM
    # Reset handler
    blob += struct.pack('<I', 0x08000141)
    # NMI handler
    blob += struct.pack('<I', 0x08000155)
    # HardFault
    blob += struct.pack('<I', 0x0800016D)
    # MemManage, BusFault, UsageFault, reserved x4
    for addr in [0x08000181, 0x08000195, 0x080001A9, 0, 0, 0, 0]:
        blob += struct.pack('<I', addr)
    # SVCall, DebugMon, reserved, PendSV, SysTick
    for addr in [0x080001BD, 0x080001D1, 0, 0x080001E5, 0x080001F9]:
        blob += struct.pack('<I', addr)

    # ── Padding to 0x100 ──────────────────────────────────────────────────
    while len(blob) < 0x100:
        blob += b'\xff'

    # ── Firmware metadata block ───────────────────────────────────────────
    blob += b'FWMETA\x00\x00'                          # custom magic
    blob += struct.pack('<I', 0xDEADBEEF)              # build magic
    blob += struct.pack('<H', 2)                        # major version
    blob += struct.pack('<H', 7)                        # minor version
    blob += struct.pack('<I', 0x20240315)               # build date YYYYMMDD
    blob += b'ORCAS_FW_v2.7\x00\x00\x00'              # firmware name (16 bytes)
    blob += struct.pack('<I', 0x0001_A000)              # code size
    blob += struct.pack('<I', 0x0000_4000)              # data size
    blob += struct.pack('<I', 0xCAFEBABE)              # checksum magic

    # ── Null-terminated strings section ───────────────────────────────────
    while len(blob) < 0x180:
        blob += b'\xff'

    strings = [
        b'ORCAS Embedded Firmware v2.7\x00',
        b'Copyright (C) 2024 BuildCored Systems\x00',
        b'Compiled: Mar 15 2024 09:42:11\x00',
        b'Target: STM32F407VGT6\x00',
        b'Flash: 0x08000000-0x080FFFFF\x00',
        b'RAM:   0x20000000-0x2001FFFF\x00',
        b'ASSERT FAILED: %s:%d\x00',
        b'HAL_Init failed\x00',
        b'SystemClock_Config error\x00',
        b'UART init OK\x00',
        b'SPI bus ready\x00',
        b'ERROR: watchdog timeout\x00',
        b'Bootloader v1.2 ready\x00',
        b'Entering DFU mode\x00',
    ]
    for s in strings:
        blob += s

    # ── ARM Thumb-2 code section (realistic-ish opcodes) ──────────────────
    while len(blob) < 0x400:
        blob += b'\xff'

    # push {r4-r7, lr}
    blob += bytes([0x2D, 0xE9, 0xF0, 0x41])
    # sub sp, sp, #0x20
    blob += bytes([0xAD, 0xF1, 0x20, 0x0D])
    # ldr r0, [pc, #offset]
    blob += bytes([0xDF, 0xF8, 0x28, 0x00])
    # bl HAL_Init
    blob += bytes([0xFF, 0xF7, 0xA2, 0xFF])
    # cbz r0, +6
    blob += bytes([0x08, 0xB1])
    # b.w error_handler
    blob += bytes([0xFF, 0xF7, 0xC4, 0xBF])
    # bl SystemClock_Config
    blob += bytes([0xFF, 0xF7, 0xB6, 0xFF])
    # movs r0, #1
    blob += bytes([0x01, 0x20])
    # str r0, [r4, #0]
    blob += bytes([0x20, 0x60])
    # pop {r4-r7, pc}
    blob += bytes([0xBD, 0xE8, 0xF0, 0x81])

    # NOP sled
    blob += bytes([0x00, 0xBF] * 16)

    # ── Memory-mapped I/O register block ──────────────────────────────────
    while len(blob) < 0x600:
        blob += b'\xff'

    io_regs = {
        'RCC_CR':    (0x40023800, 0x00030083),
        'RCC_CFGR':  (0x40023804, 0x00009400),
        'GPIOA_MODER': (0x40020000, 0xA8000000),
        'GPIOB_ODR': (0x40020414, 0x00000001),
        'USART1_SR': (0x40011000, 0x000000C0),
        'USART1_BRR':(0x40011008, 0x00000683),  # 9600 baud @ 16MHz
        'TIM2_PSC':  (0x40000028, 0x00000027),
        'ADC1_SR':   (0x40012000, 0x00000002),
        'SPI1_CR1':  (0x40013000, 0x00000347),
        'DMA1_LISR': (0x40026000, 0x00000000),
    }
    for name, (addr, val) in io_regs.items():
        blob += struct.pack('<I', addr)
        blob += struct.pack('<I', val)

    # ── Repeated pattern (DMA buffer fill value) ──────────────────────────
    while len(blob) < 0x800:
        blob += b'\xff'

    blob += b'\xAB\xCD' * 32   # repeated DMA sync marker
    blob += b'\x00' * 8        # end of DMA block

    # ── CRC32 lookup table fragment ────────────────────────────────────────
    while len(blob) < 0x900:
        blob += b'\xff'

    crc_vals = [0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA,
                0x076DC419, 0x706AF48F, 0xE963A535, 0x9E6495A3]
    for v in crc_vals:
        blob += struct.pack('<I', v)

    # ── Footer / end-of-image marker ──────────────────────────────────────
    while len(blob) < 0x1000 - 16:
        # random data padding
        blob += bytes([random.randint(0x00, 0xFF)])

    blob += b'ENDOFFW\x00'
    blob += struct.pack('<I', 0xDEADC0DE)  # end magic
    blob += struct.pack('<I', len(blob) + 4)  # image size field

    out_path = os.path.join(os.path.dirname(__file__), 'firmware_blob.bin')
    with open(out_path, 'wb') as f:
        f.write(blob)

    print(f"[OK] firmware_blob.bin written → {len(blob)} bytes ({len(blob):#06x})")


if __name__ == '__main__':
    gen_firmware()
