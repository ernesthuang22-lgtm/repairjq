#!/usr/bin/env python3
"""DA14585 整片 SPI Flash (.bin) 只读分析器（有线 J-Link 救砖辅助工具）。

功能：
1. 读取 SmartSnippets Toolbox 导出的整片 SPI Flash .bin 文件（严格只读，不修改文件）。
2. 扫描全部 4KB (0x1000) 对齐地址，识别：
   - Product Header（签名 0x70 0x52）
   - 所有 SUOTA 镜像分区（签名 0x70 0x51 0xAA）
3. 比对各分区的 code_size 与 CRC32，明确标出：
   - 原版正常分区（V1107：code_size=67964, CRC32=0x022AF141）
   - 异常分区（_m.img 已知坏固件：code_size=67960, CRC32=0xBC974D7C）
4. 直接打印 SmartSnippets Toolbox 中仅需【单独擦除的那 1 个 4KB 扇区】精确起止十六进制地址，
   并醒目提醒切勿执行全片擦除（Erase All）。
"""

from __future__ import annotations

import argparse
import dataclasses
import struct
import sys
import zlib
from pathlib import Path

SECTOR_SIZE = 0x1000  # 4096 字节
SUOTA_HEADER_SIZE = 64

PRODUCT_HEADER_SIG = b"\x70\x52"
SUOTA_IMAGE_SIG_PREFIX = b"\x70\x51\xAA"

# 原版正常固件特征
ORIGINAL_V1107_CODE_SIZE = 67964  # 0x0001097C
ORIGINAL_V1107_CRC32 = 0x022AF141

# 已知坏固件特征（_m.img）
BAD_M_IMG_CODE_SIZE = 67960  # 0x00010978
BAD_M_IMG_CRC32 = 0xBC974D7C


@dataclasses.dataclass(frozen=True)
class ProductHeader:
    address: int
    version: tuple[int, int]
    offset1: int
    offset2: int
    bd_address: bytes | None
    cfg_offset: int | None
    offsets_plausible: bool
    inside_image_payload: bool


@dataclasses.dataclass(frozen=True)
class ImagePartition:
    address: int
    magic4: bytes
    image_id: int
    code_size: int
    header_crc32: int
    actual_crc32: int | None
    crc_match: bool
    truncated: bool
    version_raw: bytes
    timestamp: int
    encryption: int
    total_size: int
    sector_count: int
    erase_sector_start: int
    erase_sector_end: int
    classification: str
    label: str


@dataclasses.dataclass(frozen=True)
class FlashAnalysisResult:
    file_path: Path | None
    total_size: int
    product_headers: list[ProductHeader]
    partitions: list[ImagePartition]
    good_partitions: list[ImagePartition]
    bad_partitions: list[ImagePartition]
    erase_target: ImagePartition | None


def configure_console_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _is_plausible_flash_offset(offset: int, flash_size: int) -> bool:
    if offset == 0xFFFFFFFF:
        return True
    return offset < flash_size and (offset % SECTOR_SIZE == 0)


def _format_version(raw: bytes) -> str:
    stripped = raw.rstrip(b"\x00\xff")
    if not stripped:
        return "(空 / 全 0xFF)"
    try:
        text = stripped.decode("ascii")
        if all(32 <= ord(ch) <= 126 for ch in text):
            return text
    except UnicodeDecodeError:
        pass
    return raw.hex(" ").upper()


def _parse_suota_partition(data: bytes, addr: int) -> ImagePartition | None:
    if addr + SUOTA_HEADER_SIZE > len(data):
        return None
    magic4 = data[addr : addr + 4]
    image_id = magic4[3]
    code_size, header_crc32 = struct.unpack_from("<II", data, addr + 4)
    version_raw = data[addr + 12 : addr + 28]
    timestamp = struct.unpack_from("<I", data, addr + 28)[0]
    encryption = data[addr + 32]

    payload_start = addr + SUOTA_HEADER_SIZE
    payload_end = payload_start + code_size
    if payload_end > len(data):
        actual_crc32: int | None = None
        truncated = True
        crc_match = False
    else:
        actual_crc32 = zlib.crc32(data[payload_start:payload_end]) & 0xFFFFFFFF
        truncated = False
        crc_match = actual_crc32 == header_crc32

    total_size = SUOTA_HEADER_SIZE + code_size
    sector_count = (total_size + SECTOR_SIZE - 1) // SECTOR_SIZE
    erase_sector_start = addr
    erase_sector_end = addr + SECTOR_SIZE - 1

    if code_size == BAD_M_IMG_CODE_SIZE and header_crc32 == BAD_M_IMG_CRC32:
        classification = "bad_m_img"
        if not truncated and crc_match:
            label = "异常分区（_m.img 已知坏固件，CRC 与坏固件特征完全一致）"
        else:
            label = "异常分区（_m.img 已知坏固件头部匹配）"
    elif code_size == ORIGINAL_V1107_CODE_SIZE and header_crc32 == ORIGINAL_V1107_CRC32:
        if not truncated and crc_match:
            classification = "original_v1107"
            label = "原版正常分区（V1107，大小与 CRC32 校验通过）"
        else:
            classification = "original_v1107_corrupt"
            label = "原版 V1107 头部，但载荷损坏或被截断！"
    elif truncated or not crc_match:
        classification = "unknown_crc_mismatch"
        label = "疑似损坏分区（未知版本，载荷 CRC 不匹配或截断）"
    else:
        classification = "unknown_valid"
        label = "其他有效分区（未知版本，CRC 自洽）"

    return ImagePartition(
        address=addr,
        magic4=magic4,
        image_id=image_id,
        code_size=code_size,
        header_crc32=header_crc32,
        actual_crc32=actual_crc32,
        crc_match=crc_match,
        truncated=truncated,
        version_raw=version_raw,
        timestamp=timestamp,
        encryption=encryption,
        total_size=total_size,
        sector_count=sector_count,
        erase_sector_start=erase_sector_start,
        erase_sector_end=erase_sector_end,
        classification=classification,
        label=label,
    )


def analyze_flash_dump(data: bytes, file_path: Path | None = None) -> FlashAnalysisResult:
    """扫描整片 SPI Flash 二进制内容并返回结构化分析结果。"""
    flash_size = len(data)
    partitions: list[ImagePartition] = []

    # 第一遍：扫描全部 4KB 对齐地址识别 SUOTA 镜像分区
    for addr in range(0, flash_size, SECTOR_SIZE):
        if addr + 3 <= flash_size and data[addr : addr + 3] == SUOTA_IMAGE_SIG_PREFIX:
            part = _parse_suota_partition(data, addr)
            if part is not None:
                partitions.append(part)

    # 计算有效镜像载荷范围，降低固件代码内偶然撞中 0x70 0x52 的误报
    payload_ranges = [
        (p.address + SUOTA_HEADER_SIZE, min(p.address + p.total_size, flash_size))
        for p in partitions
    ]

    # 第二遍：扫描全部 4KB 对齐地址识别 Product Header (0x70 0x52)
    product_headers: list[ProductHeader] = []
    for addr in range(0, flash_size, SECTOR_SIZE):
        if addr + 12 <= flash_size and data[addr : addr + 2] == PRODUCT_HEADER_SIG:
            ver0, ver1 = data[addr + 2], data[addr + 3]
            offset1, offset2 = struct.unpack_from("<II", data, addr + 4)
            bd_address: bytes | None = None
            if addr + 18 <= flash_size:
                raw_bd = data[addr + 12 : addr + 18]
                if raw_bd != b"\xff" * 6:
                    bd_address = raw_bd
            cfg_offset: int | None = None
            if addr + 24 <= flash_size:
                raw_cfg = struct.unpack_from("<I", data, addr + 20)[0]
                if raw_cfg != 0xFFFFFFFF:
                    cfg_offset = raw_cfg

            offsets_plausible = _is_plausible_flash_offset(offset1, flash_size) and _is_plausible_flash_offset(
                offset2, flash_size
            )
            inside_payload = any(start <= addr < end for start, end in payload_ranges)
            product_headers.append(
                ProductHeader(
                    address=addr,
                    version=(ver0, ver1),
                    offset1=offset1,
                    offset2=offset2,
                    bd_address=bd_address,
                    cfg_offset=cfg_offset,
                    offsets_plausible=offsets_plausible,
                    inside_image_payload=inside_payload,
                )
            )

    good_partitions = [p for p in partitions if p.classification == "original_v1107"]
    bad_partitions = [p for p in partitions if p.classification == "bad_m_img"]

    # 当且仅当定位到唯一已知坏分区时给出待擦除扇区（若缺少完好原版分区，报告中会额外警示）
    erase_target: ImagePartition | None = None
    if len(bad_partitions) == 1:
        erase_target = bad_partitions[0]

    return FlashAnalysisResult(
        file_path=file_path,
        total_size=flash_size,
        product_headers=product_headers,
        partitions=partitions,
        good_partitions=good_partitions,
        bad_partitions=bad_partitions,
        erase_target=erase_target,
    )


def analyze_flash_file(path: Path | str) -> FlashAnalysisResult:
    bin_path = Path(path)
    if not bin_path.is_file():
        raise FileNotFoundError(f"找不到 Flash 转储文件：{bin_path}")
    data = bin_path.read_bytes()
    return analyze_flash_dump(data, file_path=bin_path)


def format_report(result: FlashAnalysisResult) -> str:
    lines: list[str] = []
    lines.append("=" * 76)
    lines.append("DA14585 SPI Flash 整片转储只读分析报告")
    lines.append("=" * 76)
    if result.file_path is not None:
        lines.append(f"输入文件 : {result.file_path}")
    lines.append(
        f"镜像大小 : {result.total_size} 字节 ({result.total_size / 1024:.1f} KiB, "
        f"共 {result.total_size // SECTOR_SIZE} 个完整 4KB 扇区)"
    )
    if result.total_size % SECTOR_SIZE != 0:
        lines.append(f"提示     : 文件大小不是 4KB (0x1000) 整数倍，余数 {result.total_size % SECTOR_SIZE} 字节。")

    part_by_addr = {p.address: p for p in result.partitions}

    # Product Header 输出
    lines.append("")
    lines.append("[1] Product Header（签名 0x70 0x52）")
    if not result.product_headers:
        lines.append("  未在 4KB 对齐地址检测到 Product Header (0x70 0x52)。")
    else:
        for ph in result.product_headers:
            flags: list[str] = []
            if ph.inside_image_payload:
                flags.append("位于镜像载荷内部，疑似代码偶然命中")
            if not ph.offsets_plausible:
                flags.append("offset1/offset2 超出范围或未 4KB 对齐")
            flag_text = f" [{'; '.join(flags)}]" if flags else ""
            lines.append(f"  - 地址 0x{ph.address:06X} | version={ph.version[0]}.{ph.version[1]}{flag_text}")
            for slot_name, offset in (("offset1 (Image 1)", ph.offset1), ("offset2 (Image 2)", ph.offset2)):
                matched = part_by_addr.get(offset)
                if matched is not None:
                    lines.append(f"      {slot_name}: 0x{offset:06X} -> {matched.label}")
                elif offset == 0xFFFFFFFF:
                    lines.append(f"      {slot_name}: 0xFFFFFFFF (未设置)")
                else:
                    lines.append(f"      {slot_name}: 0x{offset:06X} (未在该地址检测到 0x70 0x51 0xAA 头)")
            if ph.bd_address is not None:
                bd_hex = ":".join(f"{b:02X}" for b in ph.bd_address)
                lines.append(f"      bd_address: {bd_hex}")
            if ph.cfg_offset is not None:
                lines.append(f"      cfg_offset: 0x{ph.cfg_offset:06X}")

    # SUOTA 分区输出
    lines.append("")
    lines.append("[2] SUOTA 镜像分区（签名 0x70 0x51 0xAA）")
    if not result.partitions:
        lines.append("  未在 4KB 对齐地址检测到任何 SUOTA 镜像分区。")
    else:
        for idx, p in enumerate(result.partitions, start=1):
            span_end = p.address + p.total_size - 1
            actual_crc_str = (
                f"0x{p.actual_crc32:08X} ({'匹配' if p.crc_match else '不匹配'})"
                if p.actual_crc32 is not None
                else "无法计算（载荷超出文件末尾/被截断）"
            )
            lines.append(f"  分区 #{idx} @ 0x{p.address:06X} - 0x{span_end:06X}（占用 {p.sector_count} 个 4KB 扇区）")
            lines.append(f"    判定结果  : {p.label}")
            lines.append(f"    头魔数    : {p.magic4.hex(' ').upper()} (image_id=0x{p.image_id:02X})")
            lines.append(f"    code_size : {p.code_size} (0x{p.code_size:08X}) | 含 64B 头共 {p.total_size} 字节")
            lines.append(f"    头部 CRC32: 0x{p.header_crc32:08X}")
            lines.append(f"    实际 CRC32: {actual_crc_str}")
            lines.append(f"    版本字段  : {_format_version(p.version_raw)} | encryption=0x{p.encryption:02X}")

    # 修复建议与待擦除扇区
    lines.append("")
    lines.append("[3] 救砖擦除建议（SmartSnippets Toolbox）")
    lines.append("!" * 76)
    lines.append("严禁全片擦除（DO NOT click Erase All）！")
    lines.append("全片擦除会抹掉原版 V1107 分区、Product Header 以及设备校准/MAC 参数！")
    lines.append("!" * 76)

    if result.bad_partitions and len(result.bad_partitions) == 1:
        target = result.bad_partitions[0]
        if result.good_partitions:
            good_addrs = ", ".join(f"0x{g.address:06X}" for g in result.good_partitions)
            lines.append(f"已确认存在完好原版正常分区（V1107）：{good_addrs}")
            lines.append("只需单独擦除异常分区（_m.img）头部所在的【1 个 4KB 扇区】，让 Bootloader 回退到原版 V1107：")
        else:
            lines.append("警告：未同时检测到完好的原版正常分区（V1107）！擦除前请务必备份原 .bin 文件并人工复核。")
            lines.append("异常分区（_m.img）头部所在的【1 个 4KB 扇区】地址如下：")

        lines.append("")
        lines.append(f"  >>> 待擦除的 1 个 4KB 扇区起始地址 : 0x{target.erase_sector_start:06X}")
        lines.append(f"  >>> 待擦除的 1 个 4KB 扇区结束地址 : 0x{target.erase_sector_end:06X}")
        lines.append(f"  >>> 扇区长度                       : {SECTOR_SIZE} 字节 (0x{SECTOR_SIZE:X})")
        lines.append("")
        lines.append(
            f"操作提示：在 SmartSnippets Toolbox -> SPI Flash 中填写 "
            f"Start = 0x{target.erase_sector_start:06X}, End = 0x{target.erase_sector_end:06X}，"
            f"仅执行该单扇区擦除，切勿点击 Erase All！"
        )
    elif len(result.bad_partitions) > 1:
        lines.append(f"警告：检测到 {len(result.bad_partitions)} 个匹配坏固件特征的分区，请人工核对后再决定擦除哪一个：")
        for bp in result.bad_partitions:
            lines.append(
                f"  - 坏分区头扇区：0x{bp.erase_sector_start:06X} - 0x{bp.erase_sector_end:06X} "
                f"(code_size={bp.code_size}, CRC32=0x{bp.header_crc32:08X})"
            )
    else:
        lines.append("未检测到已知坏固件（_m.img：code_size=67960, CRC32=0xBC974D7C）分区。")
        lines.append("请人工检查上方 [2] 分区列表中的版本与 CRC 校验状态，确认无误前不要擦除任何扇区。")

    lines.append("=" * 76)
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="DA14585 整片 SPI Flash .bin 只读分析器（定位坏分区与待擦除 4KB 扇区）"
    )
    parser.add_argument("dump_path", type=Path, help="SmartSnippets Toolbox 导出的 SPI Flash .bin 文件路径")
    return parser


def main(argv: list[str] | None = None) -> int:
    configure_console_utf8()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = analyze_flash_file(args.dump_path)
    except FileNotFoundError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1
    print(format_report(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
