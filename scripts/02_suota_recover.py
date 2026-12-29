#!/usr/bin/env python3
"""DA14585 电子价签 SUOTA 无线恢复脚本（仅允许刷入原版 BWR420_V1107.img）。

安全设计：
1. 默认开启 --dry-run 预演模式，必须显式传入 --flash 才连接设备并执行写入。
2. 连接前强校验固件大小 (68028)、SHA256、SUOTA 魔数 (70 51 AA 01)、
   code_size (67964)、CRC32 (0x022AF141) 及全文件 XOR (0x43)；任一不符立即中止。
3. 自动拦截已知坏固件特征 (code_size=67960 / CRC32=0xBC974D7C)，严禁刷入。
4. 附加 1 字节 XOR 后总长 68029 字节，按 244 字节分块（278×244 + 末块 197），
   每个分块再拆为 20 字节子包以 write-without-response 发送，避免 Windows BLE 丢包。
5. 每块写入后严格等待 SPOTA_SERV_STATUS 返回 0x02 (CMP_OK)，并将所有状态码翻译为中文。
6. 全程输出同步写入 logs/02_suota_<时间戳>.log。
"""

from __future__ import annotations

import argparse
import asyncio
import dataclasses
import datetime as dt
import hashlib
import struct
import sys
import time
import zlib
from pathlib import Path
from typing import Any, TextIO

TARGET_NAME = "NRF-000C5F"
TARGET_MAC = "24:BE:18:00:0C:5F"

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FIRMWARE_PATH = REPO_ROOT / "firmware" / "BWR420_V1107.img"
LOG_DIR = REPO_ROOT / "logs"

# 原版恢复固件（唯一允许刷入）铁律参数
EXPECTED_IMAGE_SIZE = 68028
EXPECTED_SHA256 = "7225d4b699c1cc841629270aa294b30a84801624547cfc3f5c883971b5d3b2db"
SUOTA_HEADER_SIZE = 64
EXPECTED_HEADER_MAGIC = bytes.fromhex("70 51 AA 01")
EXPECTED_CODE_SIZE = 67964  # 0x0001097C
EXPECTED_CRC32 = 0x022AF141
EXPECTED_XOR = 0x43
EXPECTED_UPLOAD_SIZE = 68029
DEFAULT_CHUNK_SIZE = 244
DEFAULT_SUBPACKET_SIZE = 20

# 已知坏固件特征（仅用于拦截与定位，严禁刷入）
BAD_FIRMWARE_CODE_SIZE = 67960  # 0x00010978
BAD_FIRMWARE_CRC32 = 0xBC974D7C

# SUOTA BLE 服务与特征 UUID
SUOTA_SERVICE_UUID = "0000fef5-0000-1000-8000-00805f9b34fb"
SPOTA_MEM_DEV_UUID = "8082caa8-41a6-4021-91c6-56f9b954cc34"
SPOTA_GPIO_MAP_UUID = "724249f0-5ec3-4b5f-8804-42345af08651"
SPOTA_PATCH_LEN_UUID = "9d84b9a3-000c-49d8-9183-855b673fda31"
SPOTA_PATCH_DATA_UUID = "457871e8-d516-4ca1-9116-57d0b17b9cb2"
SPOTA_SERV_STATUS_UUID = "5f78df94-798c-46f5-990a-b3eb6a065c88"

# SUOTA 控制命令值（uint32 小端）
MEM_DEV_SPI_AUTO = 0x13000000
MEM_DEV_END = 0xFE000000
MEM_DEV_REBOOT = 0xFD000000
GPIO_MAP_VALUE = 0x05060300

# SPOTA_SERV_STATUS 状态码
STATUS_CMP_OK = 0x02
STATUS_IMG_STARTED = 0x10

SUOTA_STATUS_MAP: dict[int, tuple[str, str]] = {
    0x01: ("SRV_STARTED", "服务已启动，等待接收指令"),
    0x02: ("CMP_OK", "操作完成成功（本块写入/结束校验通过）"),
    0x03: ("SRV_EXIT", "SUOTA 服务已退出"),
    0x04: ("CRC_ERR", "CRC32 校验错误，固件数据可能受损"),
    0x05: ("PATCH_LEN_ERR", "分块长度错误（PATCH_LEN 与写入字节数不匹配或超限）"),
    0x06: ("EXT_MEM_WRITE_ERR", "外部 SPI Flash 写入失败"),
    0x07: ("INT_MEM_ERR", "芯片内部存储错误"),
    0x08: ("INVAL_MEM_TYPE", "无效的存储设备类型"),
    0x09: ("APP_ERROR", "设备应用程序错误"),
    0x10: ("IMG_STARTED", "镜像传输已启动，设备准备接收数据块"),
    0x11: ("INVAL_IMG_BANK", "无效的镜像分区编号（Bank）"),
    0x12: ("INVAL_IMG_HDR", "无效的 SUOTA 镜像头"),
    0x13: ("INVAL_IMG_SIZE", "无效的镜像大小"),
    0x14: ("INVAL_PRODUCT_HDR", "无效的 Product Header"),
    0x15: ("SAME_IMG_ERR", "镜像与设备当前运行版本相同，被设备拒绝"),
    0x16: ("EXT_MEM_READ_ERR", "外部 SPI Flash 读取失败"),
}


class FirmwareValidationError(ValueError):
    """固件校验未通过异常。"""


class SuotaProtocolError(RuntimeError):
    """SUOTA 协议状态异常。"""


@dataclasses.dataclass(frozen=True)
class FirmwareInfo:
    path: Path
    size: int
    sha256: str
    magic: bytes
    code_size: int
    header_crc32: int
    computed_crc32: int
    xor_byte: int
    upload_size: int
    chunk_count: int
    last_chunk_size: int


class TeeLogger:
    """同时输出到终端与 UTF-8 日志文件，并立即刷新缓冲。"""

    def __init__(self, log_path: Path) -> None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_path = log_path
        self._fp: TextIO = log_path.open("w", encoding="utf-8", buffering=1)

    def log(self, message: str = "") -> None:
        ts = dt.datetime.now().strftime("%H:%M:%S.%f")[:-3]
        line = f"[{ts}] {message}" if message else ""
        print(line, flush=True)
        self._fp.write(line + "\n")
        self._fp.flush()

    def close(self) -> None:
        self._fp.close()

    def __enter__(self) -> "TeeLogger":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def configure_console_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def describe_status(code: int) -> str:
    """将 SPOTA_SERV_STATUS 单字节状态码翻译为可读中文。"""
    entry = SUOTA_STATUS_MAP.get(code)
    if entry is None:
        return f"未知状态码 0x{code:02X}"
    name, desc = entry
    return f"0x{code:02X} {name} — {desc}"


def compute_xor(data: bytes) -> int:
    """计算全部字节异或值（uint8）。"""
    result = 0
    for byte in data:
        result ^= byte
    return result & 0xFF


def build_suota_payload(data: bytes) -> tuple[bytes, int]:
    """在镜像末尾附加 1 字节全文件 XOR，返回 (payload, xor_byte)。"""
    xor_byte = compute_xor(data)
    return data + bytes([xor_byte]), xor_byte


def chunk_data(payload: bytes, chunk_size: int = DEFAULT_CHUNK_SIZE) -> list[bytes]:
    """按固定块大小切分数据（默认 244 字节）。"""
    if chunk_size <= 0:
        raise ValueError("chunk_size 必须 > 0")
    return [payload[i : i + chunk_size] for i in range(0, len(payload), chunk_size)]


def subchunk_data(chunk: bytes, subchunk_size: int = DEFAULT_SUBPACKET_SIZE) -> list[bytes]:
    """将单个分块拆分为 write-without-response 子包（默认 20 字节）。"""
    if subchunk_size <= 0:
        raise ValueError("subchunk_size 必须 > 0")
    return [chunk[i : i + subchunk_size] for i in range(0, len(chunk), subchunk_size)]


def validate_firmware_bytes(
    data: bytes,
    source_path: Path | str = DEFAULT_FIRMWARE_PATH,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> FirmwareInfo:
    """对原版恢复固件字节内容执行强校验；任意不符抛出 FirmwareValidationError。"""
    path = Path(source_path)
    errors: list[str] = []

    if len(data) < SUOTA_HEADER_SIZE:
        raise FirmwareValidationError(
            f"固件文件过小（{len(data)} 字节），不足 SUOTA 64 字节头部长度。"
        )

    magic = data[:4]
    code_size, header_crc32 = struct.unpack_from("<II", data, 4)

    # 优先显式拦截已知坏固件特征
    if code_size == BAD_FIRMWARE_CODE_SIZE or header_crc32 == BAD_FIRMWARE_CRC32:
        raise FirmwareValidationError(
            "严重警告：检测到已知坏固件特征（_m.img：code_size=67960 / CRC32=0xBC974D7C），严禁刷入！"
            f" 实际 code_size={code_size} (0x{code_size:08X}), header_crc32=0x{header_crc32:08X}"
        )

    if len(data) != EXPECTED_IMAGE_SIZE:
        errors.append(f"文件大小不符：期望 {EXPECTED_IMAGE_SIZE} 字节，实际 {len(data)} 字节")

    sha256 = hashlib.sha256(data).hexdigest().lower()
    if sha256 != EXPECTED_SHA256:
        errors.append(f"SHA256 不符：期望 {EXPECTED_SHA256}，实际 {sha256}")

    if magic != EXPECTED_HEADER_MAGIC:
        errors.append(
            f"SUOTA 头魔数不符：期望 {EXPECTED_HEADER_MAGIC.hex(' ').upper()}，"
            f"实际 {magic.hex(' ').upper()}"
        )

    if code_size != EXPECTED_CODE_SIZE:
        errors.append(
            f"SUOTA 头 code_size 不符：期望 {EXPECTED_CODE_SIZE} (0x{EXPECTED_CODE_SIZE:08X})，"
            f"实际 {code_size} (0x{code_size:08X})"
        )

    payload_end = SUOTA_HEADER_SIZE + code_size
    if payload_end > len(data):
        errors.append(
            f"载荷截断：头部声明需要 {payload_end} 字节，实际仅 {len(data)} 字节"
        )
        computed_crc32 = 0
    else:
        computed_crc32 = zlib.crc32(data[SUOTA_HEADER_SIZE:payload_end]) & 0xFFFFFFFF
        if header_crc32 != EXPECTED_CRC32:
            errors.append(
                f"SUOTA 头 CRC32 字段不符：期望 0x{EXPECTED_CRC32:08X}，实际 0x{header_crc32:08X}"
            )
        if computed_crc32 != header_crc32:
            errors.append(
                f"载荷 CRC32 校验失败：头部记录 0x{header_crc32:08X}，实际计算 0x{computed_crc32:08X}"
            )
        elif computed_crc32 != EXPECTED_CRC32:
            errors.append(
                f"载荷 CRC32 与原版不符：期望 0x{EXPECTED_CRC32:08X}，实际计算 0x{computed_crc32:08X}"
            )

    if len(data) - SUOTA_HEADER_SIZE != code_size:
        errors.append(
            f"载荷长度与 code_size 不一致：len-64={len(data) - SUOTA_HEADER_SIZE}，code_size={code_size}"
        )

    upload_payload, xor_byte = build_suota_payload(data)
    if xor_byte != EXPECTED_XOR:
        errors.append(f"全文件 XOR 校验不符：期望 0x{EXPECTED_XOR:02X}，实际 0x{xor_byte:02X}")

    if len(upload_payload) != EXPECTED_UPLOAD_SIZE:
        errors.append(
            f"附加 XOR 后总长不符：期望 {EXPECTED_UPLOAD_SIZE} 字节，实际 {len(upload_payload)} 字节"
        )

    if errors:
        raise FirmwareValidationError("固件强校验失败，已立即中止：\n  - " + "\n  - ".join(errors))

    chunks = chunk_data(upload_payload, chunk_size)
    return FirmwareInfo(
        path=path,
        size=len(data),
        sha256=sha256,
        magic=magic,
        code_size=code_size,
        header_crc32=header_crc32,
        computed_crc32=computed_crc32,
        xor_byte=xor_byte,
        upload_size=len(upload_payload),
        chunk_count=len(chunks),
        last_chunk_size=len(chunks[-1]) if chunks else 0,
    )


def validate_firmware_file(path: Path | str) -> tuple[bytes, FirmwareInfo]:
    """读取并强校验指定固件文件。"""
    fw_path = Path(path)
    if not fw_path.is_file():
        raise FirmwareValidationError(f"固件文件不存在：{fw_path}")
    data = fw_path.read_bytes()
    info = validate_firmware_bytes(data, source_path=fw_path)
    return data, info


def log_firmware_report(logger: TeeLogger, info: FirmwareInfo) -> None:
    logger.log("固件强校验通过（PASS）：")
    logger.log(f"  - 文件路径     : {info.path}")
    logger.log(f"  - 文件大小     : {info.size} 字节")
    logger.log(f"  - SHA256       : {info.sha256}")
    logger.log(f"  - SUOTA 头魔数 : {info.magic.hex(' ').upper()}")
    logger.log(f"  - code_size    : {info.code_size} (0x{info.code_size:08X})")
    logger.log(f"  - 头部 CRC32   : 0x{info.header_crc32:08X}")
    logger.log(f"  - 计算 CRC32   : 0x{info.computed_crc32:08X}")
    logger.log(f"  - 全文件 XOR   : 0x{info.xor_byte:02X}")
    logger.log(f"  - 上传总长度   : {info.upload_size} 字节（含末尾 1 字节 XOR）")
    logger.log(
        f"  - 分块计划     : {info.chunk_count - 1} 块 × {DEFAULT_CHUNK_SIZE} 字节 "
        f"+ 末块 {info.last_chunk_size} 字节 = 共 {info.chunk_count} 块"
    )


def is_target_device(address: str, names: list[str | None], target_mac: str, target_name: str) -> bool:
    norm_addr = address.replace("-", ":").upper()
    norm_target_mac = target_mac.replace("-", ":").upper()
    if norm_addr == norm_target_mac:
        return True
    for name in names:
        if name and name.strip() == target_name:
            return True
    return False


def create_log_path(prefix: str = "02_suota") -> Path:
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
    candidate = LOG_DIR / f"{prefix}_{stamp}.log"
    seq = 1
    while candidate.exists():
        candidate = LOG_DIR / f"{prefix}_{stamp}_{seq}.log"
        seq += 1
    return candidate


async def wait_for_status(
    status_queue: asyncio.Queue[int],
    disconnected_event: asyncio.Event,
    expected_code: int,
    timeout: float,
    stage: str,
) -> int:
    """严格等待指定 SUOTA 状态码；若收到其他状态码或提前断连则立即抛错中止。"""
    wait_status = asyncio.create_task(status_queue.get())
    wait_disc = asyncio.create_task(disconnected_event.wait())
    try:
        done, pending = await asyncio.wait(
            {wait_status, wait_disc},
            timeout=timeout,
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
        if not done:
            raise SuotaProtocolError(
                f"[{stage}] 等待状态 {describe_status(expected_code)} 超时（{timeout:.1f}s）。"
            )
        if wait_disc in done and not wait_status.done():
            raise SuotaProtocolError(
                f"[{stage}] 等待状态 {describe_status(expected_code)} 期间设备断开连接。"
            )
        code = wait_status.result()
        if code != expected_code:
            raise SuotaProtocolError(
                f"[{stage}] 状态码异常！期望 {describe_status(expected_code)}，"
                f"实际收到 {describe_status(code)}"
            )
        return code
    finally:
        for task in (wait_status, wait_disc):
            if not task.done():
                task.cancel()


async def perform_suota_flash(
    logger: TeeLogger,
    fw_bytes: bytes,
    args: argparse.Namespace,
) -> int:
    """执行真实 SUOTA 无线刷写。"""
    try:
        from bleak import BleakClient, BleakScanner
    except ImportError:
        logger.log("错误：未安装 bleak。请先执行：pip install -r requirements.txt")
        return 2

    upload_payload, xor_byte = build_suota_payload(fw_bytes)
    chunks = chunk_data(upload_payload, DEFAULT_CHUNK_SIZE)
    logger.log(
        f"准备真实刷写：总长 {len(upload_payload)} 字节（含 XOR 0x{xor_byte:02X}），共 {len(chunks)} 块。"
    )

    logger.log(
        f"正在扫描目标设备（超时 {args.scan_timeout:.1f}s）：MAC={args.mac} / 名称={args.name}"
    )
    discovered = await BleakScanner.discover(timeout=args.scan_timeout, return_adv=True)
    target_device = None
    target_rssi = None
    for _addr, (device, adv) in discovered.items():
        names = [getattr(device, "name", None), getattr(adv, "local_name", None)]
        if is_target_device(device.address, names, args.mac, args.name):
            target_device = device
            target_rssi = getattr(adv, "rssi", None)
            break

    if target_device is None:
        logger.log("错误：未扫描到目标设备，刷写中止。")
        return 1

    logger.log(f"已发现目标设备：{target_device.address} (RSSI={target_rssi} dBm)")

    loop = asyncio.get_running_loop()
    disconnected_event = asyncio.Event()
    status_queue: asyncio.Queue[int] = asyncio.Queue()
    connect_monotonic: float | None = None
    reboot_sent = False

    def on_disconnected(*_args: Any) -> None:
        elapsed_text = (
            f"{time.monotonic() - connect_monotonic:.3f}s" if connect_monotonic is not None else "连接阶段"
        )
        if reboot_sent:
            logger.log(f"[断开回调] 已发送重启命令后设备断开（预期行为），耗时 {elapsed_text}。")
        else:
            logger.log(f"[断开回调] 设备意外断开连接！距离建链耗时：{elapsed_text}")
        loop.call_soon_threadsafe(disconnected_event.set)

    def on_status_notify(_sender: Any, data: bytearray) -> None:
        if not data:
            logger.log("[状态通知] 收到空数据包！")
            return
        code = data[0]
        extra = f" (原始字节: {bytes(data).hex(' ').upper()})" if len(data) != 1 else ""
        logger.log(f"[状态通知] {describe_status(code)}{extra}")
        loop.call_soon_threadsafe(status_queue.put_nowait, code)

    client = BleakClient(target_device, disconnected_callback=on_disconnected, timeout=15.0)
    notify_started = False
    try:
        logger.log(f"正在连接 {target_device.address} ...")
        await client.connect()
        connect_monotonic = time.monotonic()
        logger.log(f"连接成功！MTU={getattr(client, 'mtu_size', '(未知)')}")

        # 确认全部 5 个 SUOTA 特征存在
        required_uuids = {
            "SPOTA_MEM_DEV": SPOTA_MEM_DEV_UUID,
            "SPOTA_GPIO_MAP": SPOTA_GPIO_MAP_UUID,
            "SPOTA_PATCH_LEN": SPOTA_PATCH_LEN_UUID,
            "SPOTA_PATCH_DATA": SPOTA_PATCH_DATA_UUID,
            "SPOTA_SERV_STATUS": SPOTA_SERV_STATUS_UUID,
        }
        services = client.services
        found_chars: dict[str, Any] = {}
        for label, uuid in required_uuids.items():
            char = services.get_characteristic(uuid) if services is not None else None
            if char is None:
                logger.log(f"错误：缺少必要特征 {label} ({uuid})，中止刷写！")
                return 1
            found_chars[label] = char
        logger.log("已确认 5 个 SUOTA 特征全部就绪。")

        # 1. 订阅状态通知
        logger.log("步骤 1/5：订阅 SPOTA_SERV_STATUS 通知...")
        await client.start_notify(found_chars["SPOTA_SERV_STATUS"], on_status_notify)
        notify_started = True

        # 2. 写入 SPOTA_MEM_DEV = 0x13000000（SPI Flash 自动选区）
        mem_dev_bytes = struct.pack("<I", MEM_DEV_SPI_AUTO)
        logger.log(
            f"步骤 2/5：写入 SPOTA_MEM_DEV = 0x{MEM_DEV_SPI_AUTO:08X} (LE: {mem_dev_bytes.hex(' ').upper()})..."
        )
        await client.write_gatt_char(found_chars["SPOTA_MEM_DEV"], mem_dev_bytes, response=True)
        await wait_for_status(
            status_queue, disconnected_event, STATUS_IMG_STARTED, args.notify_timeout, "IMG_STARTED"
        )

        # 3. 写入 SPOTA_GPIO_MAP = 0x05060300
        gpio_map_bytes = struct.pack("<I", GPIO_MAP_VALUE)
        logger.log(
            f"步骤 3/5：写入 SPOTA_GPIO_MAP = 0x{GPIO_MAP_VALUE:08X} (LE: {gpio_map_bytes.hex(' ').upper()})..."
        )
        await client.write_gatt_char(found_chars["SPOTA_GPIO_MAP"], gpio_map_bytes, response=True)
        if not status_queue.empty():
            unexpected = status_queue.get_nowait()
            raise SuotaProtocolError(f"[GPIO_MAP] 收到非预期状态：{describe_status(unexpected)}")

        # 4. 逐块推送数据（278×244 + 末块 197）
        logger.log(
            f"步骤 4/5：开始推送固件数据（共 {len(chunks)} 块，子包 {DEFAULT_SUBPACKET_SIZE}B WWR，"
            f"子包间隔 {args.subpacket_delay:.3f}s）..."
        )
        current_patch_len: int | None = None
        sent_bytes = 0
        t_start = time.monotonic()

        for idx, chunk in enumerate(chunks, start=1):
            if disconnected_event.is_set() or not client.is_connected:
                raise SuotaProtocolError(f"[块 {idx}/{len(chunks)}] 写入前连接已断开。")

            if len(chunk) != current_patch_len:
                patch_len_bytes = struct.pack("<H", len(chunk))
                logger.log(
                    f"更新 SPOTA_PATCH_LEN = {len(chunk)} (LE: {patch_len_bytes.hex(' ').upper()})"
                )
                await client.write_gatt_char(
                    found_chars["SPOTA_PATCH_LEN"], patch_len_bytes, response=True
                )
                current_patch_len = len(chunk)

            for sub in subchunk_data(chunk, DEFAULT_SUBPACKET_SIZE):
                await client.write_gatt_char(
                    found_chars["SPOTA_PATCH_DATA"], sub, response=False
                )
                if args.subpacket_delay > 0:
                    await asyncio.sleep(args.subpacket_delay)

            await wait_for_status(
                status_queue,
                disconnected_event,
                STATUS_CMP_OK,
                args.notify_timeout,
                f"块 {idx}/{len(chunks)}",
            )
            sent_bytes += len(chunk)
            pct = sent_bytes * 100.0 / len(upload_payload)
            logger.log(
                f"块 {idx:3d}/{len(chunks)} 确认 OK ({len(chunk):3d}B) | 累计 {sent_bytes:5d}/{len(upload_payload)} ({pct:5.1f}%)"
            )

        elapsed_tx = time.monotonic() - t_start
        logger.log(f"全部 {len(chunks)} 块写入并校验通过，耗时 {elapsed_tx:.2f}s。")

        # 5. 发送 END 并等待 CMP_OK，再发送 REBOOT
        end_bytes = struct.pack("<I", MEM_DEV_END)
        logger.log(
            f"步骤 5/5：写入 SPOTA_MEM_DEV END = 0x{MEM_DEV_END:08X} (LE: {end_bytes.hex(' ').upper()})..."
        )
        await client.write_gatt_char(found_chars["SPOTA_MEM_DEV"], end_bytes, response=True)
        await wait_for_status(
            status_queue, disconnected_event, STATUS_CMP_OK, args.notify_timeout, "END_VERIFY"
        )
        logger.log("镜像 END 校验成功！正在发送 REBOOT 命令...")

        reboot_bytes = struct.pack("<I", MEM_DEV_REBOOT)
        reboot_sent = True
        try:
            await client.write_gatt_char(found_chars["SPOTA_MEM_DEV"], reboot_bytes, response=True)
            logger.log(
                f"已写入 SPOTA_MEM_DEV REBOOT = 0x{MEM_DEV_REBOOT:08X} (LE: {reboot_bytes.hex(' ').upper()})。"
            )
        except Exception as exc:
            logger.log(f"发送 REBOOT 后设备立即断开（常见正常现象）：{type(exc).__name__}: {exc}")

        logger.log("SUOTA 无线恢复流程完成！请观察电子价签是否重启并恢复正常显示。")
        return 0

    except SuotaProtocolError as exc:
        logger.log(f"协议错误，已立即中止：{exc}")
        return 1
    except Exception as exc:
        logger.log(f"刷写过程发生异常，已中止：{type(exc).__name__}: {exc}")
        return 1
    finally:
        if notify_started and client.is_connected and not reboot_sent:
            try:
                await client.stop_notify(found_chars["SPOTA_SERV_STATUS"])
            except Exception:
                pass
        if client.is_connected:
            try:
                await client.disconnect()
            except Exception:
                pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="DA14585 电子价签 SUOTA 无线恢复工具（默认 --dry-run，必须显式 --flash 才写入）"
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="预演模式（默认）：仅强校验固件并打印分块计划，不连接或写入设备",
    )
    mode.add_argument(
        "--flash",
        action="store_true",
        help="真实刷写模式：通过校验后连接目标设备并推送原版恢复固件",
    )
    parser.add_argument(
        "--firmware",
        type=Path,
        default=DEFAULT_FIRMWARE_PATH,
        help=f"待校验固件路径（默认 {DEFAULT_FIRMWARE_PATH}）",
    )
    parser.add_argument("--mac", default=TARGET_MAC, help=f"目标设备 MAC（默认 {TARGET_MAC}）")
    parser.add_argument("--name", default=TARGET_NAME, help=f"目标设备广播名（默认 {TARGET_NAME}）")
    parser.add_argument("--scan-timeout", type=float, default=15.0, help="扫描超时秒数（默认 15）")
    parser.add_argument(
        "--notify-timeout", type=float, default=15.0, help="等待状态通知超时秒数（默认 15）"
    )
    parser.add_argument(
        "--subpacket-delay",
        type=float,
        default=0.01,
        help="20 字节子包发送间隔秒数（默认 0.01）",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    configure_console_utf8()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.scan_timeout <= 0 or args.notify_timeout <= 0 or args.subpacket_delay < 0:
        parser.error("scan-timeout / notify-timeout 必须 > 0，subpacket-delay 必须 >= 0。")

    dry_run = not args.flash
    log_path = create_log_path("02_suota")

    with TeeLogger(log_path) as logger:
        logger.log("DA14585 SUOTA 无线恢复工具启动")
        logger.log(f"日志文件：{log_path}")
        logger.log(f"运行模式：{'DRY-RUN 预演模式（不连接、不写入）' if dry_run else 'FLASH 真实刷写模式'}")

        try:
            fw_bytes, info = validate_firmware_file(args.firmware)
        except FirmwareValidationError as exc:
            logger.log(f"错误：{exc}")
            return 1

        log_firmware_report(logger, info)

        if dry_run:
            logger.log("DRY-RUN 预演完成：未连接 BLE 设备，未执行任何写入。")
            logger.log("如需在 Windows 下真实恢复，请确认 01_ble_diagnose.py 保活通过后执行：")
            logger.log("  python scripts\\02_suota_recover.py --flash")
            return 0

        return asyncio.run(perform_suota_flash(logger, fw_bytes, args))


if __name__ == "__main__":
    raise SystemExit(main())
