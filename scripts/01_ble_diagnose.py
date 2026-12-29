#!/usr/bin/env python3
"""DA14585 电子价签 BLE 只读诊断脚本（绝不写入任何特征值）。

功能：
1. 扫描指定时长（默认 15 秒）定位 MAC 24:BE:18:00:0C:5F / 广播名 NRF-000C5F。
2. 建立只读 GATT 连接，打印 RSSI、MTU 以及 SUOTA 服务 (0000fef5) 特征列表。
3. 注册 disconnected_callback 精确记录断开秒数。
4. 静默保活 20 秒，每 2 秒打印连接状态，连接失败或意外断开时最多重试 2 次。
5. 所有终端输出同步写入 logs/01_diagnose_<时间戳>.log。

安全承诺：
- 本脚本严禁调用 write_gatt_char / write_gatt_descriptor / start_notify。
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import sys
import time
from pathlib import Path
from typing import Any, TextIO

TARGET_NAME = "NRF-000C5F"
TARGET_MAC = "24:BE:18:00:0C:5F"

SUOTA_SERVICE_UUID = "0000fef5-0000-1000-8000-00805f9b34fb"
SUOTA_CHAR_NAMES: dict[str, str] = {
    "8082caa8-41a6-4021-91c6-56f9b954cc34": "SPOTA_MEM_DEV",
    "724249f0-5ec3-4b5f-8804-42345af08651": "SPOTA_GPIO_MAP",
    "9d84b9a3-000c-49d8-9183-855b673fda31": "SPOTA_PATCH_LEN",
    "457871e8-d516-4ca1-9116-57d0b17b9cb2": "SPOTA_PATCH_DATA",
    "5f78df94-798c-46f5-990a-b3eb6a065c88": "SPOTA_SERV_STATUS",
}

DEFAULT_SCAN_TIMEOUT = 15.0
DEFAULT_KEEPALIVE_SECONDS = 20.0
DEFAULT_KEEPALIVE_INTERVAL = 2.0
DEFAULT_MAX_RETRIES = 2

REPO_ROOT = Path(__file__).resolve().parent.parent
LOG_DIR = REPO_ROOT / "logs"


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
    """在 Windows 控制台尽量启用 UTF-8，避免中文或符号触发编码异常。"""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def is_target_device(address: str, names: list[str | None], target_mac: str, target_name: str) -> bool:
    """按 MAC（忽略大小写与分隔符差异）或广播名匹配目标设备。"""
    norm_addr = address.replace("-", ":").upper()
    norm_target_mac = target_mac.replace("-", ":").upper()
    if norm_addr == norm_target_mac:
        return True
    for name in names:
        if name and name.strip() == target_name:
            return True
    return False


def create_log_path(prefix: str = "01_diagnose") -> Path:
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
    candidate = LOG_DIR / f"{prefix}_{stamp}.log"
    seq = 1
    while candidate.exists():
        candidate = LOG_DIR / f"{prefix}_{stamp}_{seq}.log"
        seq += 1
    return candidate


async def scan_for_target(
    logger: TeeLogger,
    target_mac: str,
    target_name: str,
    scan_timeout: float,
) -> tuple[Any, Any] | None:
    """执行只读 BLE 扫描并定位目标设备。"""
    from bleak import BleakScanner

    logger.log(f"开始只读扫描 BLE 设备（超时 {scan_timeout:.1f}s），目标 MAC={target_mac} / 名称={target_name}")
    discovered = await BleakScanner.discover(timeout=scan_timeout, return_adv=True)
    logger.log(f"扫描结束，共发现 {len(discovered)} 个 BLE 广播设备。")

    for _addr, (device, adv) in discovered.items():
        candidate_names = [getattr(device, "name", None), getattr(adv, "local_name", None)]
        if is_target_device(device.address, candidate_names, target_mac, target_name):
            rssi = getattr(adv, "rssi", None)
            if rssi is None:
                rssi = getattr(device, "rssi", None)
            logger.log("已定位目标设备：")
            logger.log(f"  - MAC / Address : {device.address}")
            logger.log(f"  - Device Name   : {getattr(device, 'name', None) or '(无)'}")
            logger.log(f"  - Local Name    : {getattr(adv, 'local_name', None) or '(无)'}")
            logger.log(f"  - RSSI          : {rssi} dBm" if rssi is not None else "  - RSSI          : (未知)")
            service_uuids = getattr(adv, "service_uuids", None) or []
            if service_uuids:
                logger.log(f"  - 广播服务 UUID : {', '.join(service_uuids)}")
            return device, adv

    logger.log("未在本次扫描中发现目标设备。")
    if discovered:
        logger.log("附近可见设备（最多显示前 10 个，供排查）：")
        for idx, (_addr, (device, adv)) in enumerate(discovered.items()):
            if idx >= 10:
                break
            rssi = getattr(adv, "rssi", None)
            name = getattr(adv, "local_name", None) or getattr(device, "name", None) or "(无名称)"
            logger.log(f"  [{idx + 1}] {device.address} | RSSI={rssi} | Name={name}")
    return None


def log_services_readonly(logger: TeeLogger, client: Any) -> bool:
    """只读枚举 GATT 服务与 SUOTA (0000fef5) 特征列表，绝不写入或订阅。"""
    services = client.services
    all_services = list(services) if services is not None else []
    logger.log(f"共枚举到 {len(all_services)} 个 GATT 服务：")

    suota_found = False
    for svc in all_services:
        svc_uuid = svc.uuid.lower()
        tag = "  [SUOTA 目标服务]" if svc_uuid == SUOTA_SERVICE_UUID else ""
        logger.log(f"  - Service {svc.uuid} (handle={getattr(svc, 'handle', '?')}){tag}")
        if svc_uuid == SUOTA_SERVICE_UUID:
            suota_found = True
            chars = list(svc.characteristics)
            logger.log(f"    SUOTA 服务包含 {len(chars)} 个特征（只读枚举，未执行任何写入/订阅）：")
            for char in chars:
                c_uuid = char.uuid.lower()
                c_name = SUOTA_CHAR_NAMES.get(c_uuid, "UNKNOWN_CHAR")
                props = ", ".join(char.properties) if char.properties else "(无)"
                max_wwr = getattr(char, "max_write_without_response_size", None)
                extra = f", max_wwr={max_wwr}" if max_wwr is not None else ""
                logger.log(
                    f"      * {c_name:<18} UUID={char.uuid} "
                    f"handle={getattr(char, 'handle', '?')} props=[{props}]{extra}"
                )
                for desc in getattr(char, "descriptors", []) or []:
                    logger.log(
                        f"          desc UUID={desc.uuid} handle={getattr(desc, 'handle', '?')}"
                    )

    if not suota_found:
        logger.log(f"警告：未发现目标 SUOTA 服务 {SUOTA_SERVICE_UUID}！")
    return suota_found


async def run_diagnose_attempt(
    logger: TeeLogger,
    target_mac: str,
    target_name: str,
    scan_timeout: float,
    keepalive_seconds: float,
    keepalive_interval: float,
    attempt_idx: int,
    total_attempts: int,
) -> bool:
    """执行单次只读诊断尝试。返回 True 表示成功完成完整保活周期。"""
    from bleak import BleakClient

    logger.log("=" * 72)
    logger.log(f"第 {attempt_idx}/{total_attempts} 次尝试（严格只读模式）")

    found = await scan_for_target(logger, target_mac, target_name, scan_timeout)
    if found is None:
        return False

    device, _adv = found
    loop = asyncio.get_running_loop()
    disconnected_event = asyncio.Event()
    connect_monotonic: float | None = None
    disconnect_elapsed: float | None = None

    def on_disconnected(*_args: Any) -> None:
        nonlocal disconnect_elapsed
        if connect_monotonic is not None and disconnect_elapsed is None:
            disconnect_elapsed = time.monotonic() - connect_monotonic
        elapsed_text = f"{disconnect_elapsed:.3f}s" if disconnect_elapsed is not None else "连接阶段"
        logger.log(f"[断开回调] 设备已断开连接！距离建链耗时：{elapsed_text}")
        loop.call_soon_threadsafe(disconnected_event.set)

    client = BleakClient(device, disconnected_callback=on_disconnected, timeout=15.0)
    try:
        logger.log(f"正在建立 BLE 连接：{device.address} ...")
        await client.connect()
        connect_monotonic = time.monotonic()
        logger.log(f"连接成功！is_connected={client.is_connected}")

        mtu = getattr(client, "mtu_size", None)
        logger.log(f"当前协商 MTU：{mtu} 字节" if mtu is not None else "当前协商 MTU：(后端未提供)")

        suota_found = log_services_readonly(logger, client)
        if not suota_found:
            logger.log("提示：继续执行静默保活观察，以便评估链路稳定性。")

        logger.log(
            f"开始静默保活观察：总时长 {keepalive_seconds:.1f}s，每 {keepalive_interval:.1f}s 记录一次状态..."
        )
        deadline = connect_monotonic + keepalive_seconds
        next_tick = connect_monotonic + keepalive_interval

        while True:
            now = time.monotonic()
            if disconnected_event.is_set() or not client.is_connected:
                elapsed = disconnect_elapsed if disconnect_elapsed is not None else (now - connect_monotonic)
                logger.log(f"静默保活中断：连接已在 {elapsed:.3f}s 时断开。")
                return False

            if now >= deadline:
                elapsed = now - connect_monotonic
                logger.log(
                    f"静默保活完成！连接持续稳定 {elapsed:.3f}s，状态 is_connected={client.is_connected}。"
                )
                return True

            sleep_for = min(next_tick - now, deadline - now)
            if sleep_for > 0:
                try:
                    await asyncio.wait_for(disconnected_event.wait(), timeout=sleep_for)
                    elapsed = (
                        disconnect_elapsed
                        if disconnect_elapsed is not None
                        else (time.monotonic() - connect_monotonic)
                    )
                    logger.log(f"静默保活中断（事件唤醒）：连接已在 {elapsed:.3f}s 时断开。")
                    return False
                except asyncio.TimeoutError:
                    pass

            now = time.monotonic()
            elapsed = now - connect_monotonic
            logger.log(f"[保活心跳] elapsed={elapsed:6.2f}s | is_connected={client.is_connected}")
            next_tick = now + keepalive_interval

    except Exception as exc:
        if connect_monotonic is not None:
            elapsed = time.monotonic() - connect_monotonic
            logger.log(f"诊断异常（已连接 {elapsed:.3f}s）：{type(exc).__name__}: {exc}")
        else:
            logger.log(f"连接失败：{type(exc).__name__}: {exc}")
        return False
    finally:
        if client.is_connected:
            try:
                logger.log("正在主动断开只读诊断连接...")
                await client.disconnect()
            except Exception as exc:
                logger.log(f"断开连接时忽略异常：{type(exc).__name__}: {exc}")


async def async_main(args: argparse.Namespace) -> int:
    log_path = create_log_path("01_diagnose")
    total_attempts = 1 + args.retries
    with TeeLogger(log_path) as logger:
        logger.log("DA14585 电子价签 BLE 只读诊断工具启动")
        logger.log(f"日志文件：{log_path}")
        logger.log("安全确认：严格只读模式，绝不写入任何 GATT 特征值或订阅通知。")
        logger.log(
            f"参数：MAC={args.mac}, Name={args.name}, scan={args.scan_timeout}s, "
            f"keepalive={args.keepalive}s, interval={args.interval}s, max_retries={args.retries}"
        )

        try:
            import bleak  # noqa: F401
        except ImportError:
            logger.log("错误：未安装 bleak。请先执行：pip install -r requirements.txt")
            return 2

        for attempt in range(1, total_attempts + 1):
            ok = await run_diagnose_attempt(
                logger=logger,
                target_mac=args.mac,
                target_name=args.name,
                scan_timeout=args.scan_timeout,
                keepalive_seconds=args.keepalive,
                keepalive_interval=args.interval,
                attempt_idx=attempt,
                total_attempts=total_attempts,
            )
            if ok:
                logger.log("诊断结论：PASS — 目标设备连接稳定，可继续进行预演与评估是否无线恢复。")
                return 0
            if attempt < total_attempts:
                logger.log(f"等待 2.0s 后进行重试（剩余重试 {total_attempts - attempt} 次）...")
                await asyncio.sleep(2.0)

        logger.log("诊断结论：FAIL — 全部尝试均未完成 20 秒稳定保活，请检查电量、距离、干扰或改用 J-Link 方案。")
        return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="DA14585 BLE 只读诊断工具（不写入任何特征值）")
    parser.add_argument("--mac", default=TARGET_MAC, help=f"目标设备 MAC（默认 {TARGET_MAC}）")
    parser.add_argument("--name", default=TARGET_NAME, help=f"目标设备广播名（默认 {TARGET_NAME}）")
    parser.add_argument("--scan-timeout", type=float, default=DEFAULT_SCAN_TIMEOUT, help="扫描超时秒数（默认 15）")
    parser.add_argument(
        "--keepalive", type=float, default=DEFAULT_KEEPALIVE_SECONDS, help="静默保活时长秒数（默认 20）"
    )
    parser.add_argument(
        "--interval", type=float, default=DEFAULT_KEEPALIVE_INTERVAL, help="保活打印间隔秒数（默认 2）"
    )
    parser.add_argument("--retries", type=int, default=DEFAULT_MAX_RETRIES, help="失败后最大重试次数（默认 2）")
    return parser


def main(argv: list[str] | None = None) -> int:
    configure_console_utf8()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.retries < 0 or args.scan_timeout <= 0 or args.keepalive <= 0 or args.interval <= 0:
        parser.error("retries 必须 >= 0，scan-timeout / keepalive / interval 必须 > 0。")
    return asyncio.run(async_main(args))


if __name__ == "__main__":
    raise SystemExit(main())
