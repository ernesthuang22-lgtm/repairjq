"""DA14585 修复工具集离线单元测试（无需蓝牙适配器、J-Link 或 bleak）。"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import struct
import sys
import zlib
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
REAL_FIRMWARE_PATH = REPO_ROOT / "firmware" / "BWR420_V1107.img"

FLASH_256KB = 256 * 1024
SECTOR_SIZE = 0x1000


def _load_script(module_name: str, filename: str) -> ModuleType:
    path = SCRIPTS_DIR / filename
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


ble_diag = _load_script("ble_diagnose_mod", "01_ble_diagnose.py")
suota = _load_script("suota_recover_mod", "02_suota_recover.py")
flash_an = _load_script("flash_analyze_mod", "03_flash_analyze.py")


def _make_suota_header(
    magic4: bytes,
    code_size: int,
    crc32: int,
    version: bytes = b"\xff" * 16,
    timestamp: int = 0xFFFFFFFF,
    encryption: int = 0x00,
) -> bytes:
    header = bytearray(b"\xff" * 64)
    header[0:4] = magic4
    struct.pack_into("<II", header, 4, code_size, crc32)
    header[12:28] = version.ljust(16, b"\xff")[:16]
    struct.pack_into("<I", header, 28, timestamp)
    header[32] = encryption
    return bytes(header)


def _make_mock_bad_image() -> bytes:
    payload = b"\x5a" * suota.BAD_FIRMWARE_CODE_SIZE
    header = _make_suota_header(
        magic4=b"\x70\x51\xaa\x01",
        code_size=suota.BAD_FIRMWARE_CODE_SIZE,
        crc32=suota.BAD_FIRMWARE_CRC32,
    )
    return header + payload


def _make_product_header(
    offset1: int,
    offset2: int,
    version: tuple[int, int] = (1, 0),
    bd_address: bytes = bytes.fromhex("24 BE 18 00 0C 5F"),
    cfg_offset: int = 0xFFFFFFFF,
) -> bytes:
    buf = bytearray(b"\xff" * 32)
    buf[0:2] = b"\x70\x52"
    buf[2:4] = bytes(version)
    struct.pack_into("<II", buf, 4, offset1, offset2)
    buf[12:18] = bd_address
    struct.pack_into("<I", buf, 20, cfg_offset)
    return bytes(buf)


def _make_256kb_flash_with_both_images(
    v1107_offset: int = 0x008000,
    bad_offset: int = 0x020000,
    ph_offset: int = 0x038000,
) -> tuple[bytes, bool]:
    flash = bytearray(b"\xff" * FLASH_256KB)

    if REAL_FIRMWARE_PATH.is_file():
        v1107_img = REAL_FIRMWARE_PATH.read_bytes()
        used_real = True
    else:
        payload = bytearray(b"\xa5" * suota.EXPECTED_CODE_SIZE)
        # 若没有真实文件，构造一个满足大小与 CRC32 校验自洽的模拟镜像头
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        v1107_img = _make_suota_header(
            b"\x70\x51\xaa\x01", suota.EXPECTED_CODE_SIZE, crc
        ) + bytes(payload)
        used_real = False

    bad_img = bytearray(_make_mock_bad_image())
    # 故意在坏分区载荷内部 4KB 对齐处埋入 0x70 0x52，测试误报防护
    bad_img[0x2000 : 0x2002] = b"\x70\x52"

    ph = _make_product_header(offset1=v1107_offset, offset2=bad_offset)

    flash[v1107_offset : v1107_offset + len(v1107_img)] = v1107_img
    flash[bad_offset : bad_offset + len(bad_img)] = bad_img
    flash[ph_offset : ph_offset + len(ph)] = ph
    return bytes(flash), used_real


# ---------------------------------------------------------------------------
# 1. 固件校验与 SUOTA XOR/分块测试
# ---------------------------------------------------------------------------


def test_real_or_mock_firmware_validation_and_chunking(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    if REAL_FIRMWARE_PATH.is_file():
        fw_bytes, info = suota.validate_firmware_file(REAL_FIRMWARE_PATH)
        assert info.size == 68028
        assert info.sha256 == "7225d4b699c1cc841629270aa294b30a84801624547cfc3f5c883971b5d3b2db"
        assert info.magic == bytes.fromhex("70 51 AA 01")
        assert info.code_size == 67964
        assert info.header_crc32 == 0x022AF141
        assert info.computed_crc32 == 0x022AF141
        assert info.xor_byte == 0x43
        assert info.upload_size == 68029
        assert info.chunk_count == 279
        assert info.last_chunk_size == 197

        payload, xor_byte = suota.build_suota_payload(fw_bytes)
        assert xor_byte == 0x43
        assert len(payload) == 68029
        assert payload[-1] == 0x43

        chunks = suota.chunk_data(payload, 244)
        assert len(chunks) == 279
        assert all(len(c) == 244 for c in chunks[:-1])
        assert len(chunks[-1]) == 197
        assert b"".join(chunks) == payload

        # 验证 20 字节子包切片可无损还原
        for sample in (chunks[0], chunks[-1]):
            subs = suota.subchunk_data(sample, 20)
            assert all(1 <= len(s) <= 20 for s in subs)
            assert b"".join(subs) == sample
    else:
        # 无真实文件时构造模拟 68028B 镜像测试分块与 XOR 拼接算法
        mock_payload = bytes([0x11]) * 67964
        mock_crc = zlib.crc32(mock_payload) & 0xFFFFFFFF
        mock_img = _make_suota_header(b"\x70\x51\xaa\x01", 67964, mock_crc) + mock_payload
        assert len(mock_img) == 68028

        # 替换预期哈希/CRC/XOR 后测试强校验通道
        monkeypatch.setattr(suota, "EXPECTED_SHA256", hashlib.sha256(mock_img).hexdigest())
        monkeypatch.setattr(suota, "EXPECTED_CRC32", mock_crc)
        monkeypatch.setattr(suota, "EXPECTED_XOR", suota.compute_xor(mock_img))
        info = suota.validate_firmware_bytes(mock_img, source_path=tmp_path / "mock.img")
        assert info.upload_size == 68029
        assert info.chunk_count == 279
        assert info.last_chunk_size == 197

        payload, xor_byte = suota.build_suota_payload(mock_img)
        assert len(payload) == 68029
        assert payload[-1] == xor_byte
        chunks = suota.chunk_data(payload, 244)
        assert len(chunks) == 279
        assert all(len(c) == 244 for c in chunks[:-1])
        assert len(chunks[-1]) == 197
        assert b"".join(chunks) == payload


def test_validate_rejects_known_bad_firmware() -> None:
    bad_img = _make_mock_bad_image()
    with pytest.raises(suota.FirmwareValidationError, match="已知坏固件"):
        suota.validate_firmware_bytes(bad_img, source_path="bad_m.img")


def test_validate_rejects_corrupted_firmware() -> None:
    if REAL_FIRMWARE_PATH.is_file():
        corrupted = bytearray(REAL_FIRMWARE_PATH.read_bytes())
        corrupted[100] ^= 0x01
        with pytest.raises(suota.FirmwareValidationError, match="校验失败"):
            suota.validate_firmware_bytes(bytes(corrupted), source_path="corrupted.img")
    else:
        short_img = b"\x70\x51\xaa\x01" + b"\x00" * 100
        with pytest.raises(suota.FirmwareValidationError):
            suota.validate_firmware_bytes(short_img, source_path="short.img")


def test_validate_rejects_wrong_size_and_magic() -> None:
    bad_magic = bytearray(b"\x00" * 68028)
    bad_magic[0:4] = b"\xde\xad\xbe\xef"
    with pytest.raises(suota.FirmwareValidationError, match="魔数"):
        suota.validate_firmware_bytes(bytes(bad_magic), source_path="wrong_magic.img")

    with pytest.raises(suota.FirmwareValidationError, match="文件大小不符"):
        suota.validate_firmware_bytes(b"\x70\x51\xaa\x01" + b"\x00" * 64, source_path="tiny.img")


def test_suota_status_chinese_translation() -> None:
    assert "IMG_STARTED" in suota.describe_status(0x10)
    assert "启动" in suota.describe_status(0x10)
    assert "CMP_OK" in suota.describe_status(0x02)
    assert "成功" in suota.describe_status(0x02)
    assert "CRC_ERR" in suota.describe_status(0x04)
    assert "PATCH_LEN_ERR" in suota.describe_status(0x05)
    assert "未知状态码 0xEE" == suota.describe_status(0xEE)


def test_suota_cli_default_dry_run_and_bad_firmware_abort(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(suota, "LOG_DIR", tmp_path / "logs")

    bad_path = tmp_path / "bad_m.img"
    bad_path.write_bytes(_make_mock_bad_image())
    rc_bad = suota.main(["--flash", "--firmware", str(bad_path)])
    assert rc_bad == 1
    out_bad = capsys.readouterr().out
    assert "已知坏固件" in out_bad

    if REAL_FIRMWARE_PATH.is_file():
        rc_dry = suota.main([])
        assert rc_dry == 0
        out_dry = capsys.readouterr().out
        assert "DRY-RUN 预演模式" in out_dry
        assert "278 块 × 244 字节 + 末块 197 字节" in out_dry
        assert "0x43" in out_dry
        log_files = list((tmp_path / "logs").glob("02_suota_*.log"))
        assert len(log_files) == 2


# ---------------------------------------------------------------------------
# 2. 01_ble_diagnose.py 只读安全与目标匹配测试
# ---------------------------------------------------------------------------


def test_ble_diagnose_is_strictly_readonly() -> None:
    src = (SCRIPTS_DIR / "01_ble_diagnose.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    forbidden = {"write_gatt_char", "write_gatt_descriptor", "start_notify"}
    found_calls: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr in forbidden:
                found_calls.add(node.func.attr)
            elif isinstance(node.func, ast.Name) and node.func.id in forbidden:
                found_calls.add(node.func.id)
    assert found_calls == set(), f"01_ble_diagnose.py 不得调用写入/订阅 API: {found_calls}"


def test_ble_target_matching() -> None:
    assert ble_diag.is_target_device("24:be:18:00:0c:5f", [None], "24:BE:18:00:0C:5F", "NRF-000C5F")
    assert ble_diag.is_target_device("24-BE-18-00-0C-5F", [None], "24:BE:18:00:0C:5F", "NRF-000C5F")
    assert ble_diag.is_target_device("AA:BB:CC:DD:EE:FF", ["NRF-000C5F"], "24:BE:18:00:0C:5F", "NRF-000C5F")
    assert not ble_diag.is_target_device("AA:BB:CC:DD:EE:FF", ["OTHER-TAG"], "24:BE:18:00:0C:5F", "NRF-000C5F")


# ---------------------------------------------------------------------------
# 3. 03_flash_analyze.py 256KB SPI Flash 转储分析测试
# ---------------------------------------------------------------------------


def test_flash_analyze_detects_product_header_good_and_bad_partitions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dump_bytes, used_real = _make_256kb_flash_with_both_images(
        v1107_offset=0x008000,
        bad_offset=0x020000,
        ph_offset=0x038000,
    )
    dump_path = tmp_path / "mock_256kb.bin"
    dump_path.write_bytes(dump_bytes)

    result = flash_an.analyze_flash_file(dump_path)
    assert result.total_size == FLASH_256KB

    # Product Header 识别与载荷内误报标记
    ph_by_addr = {ph.address: ph for ph in result.product_headers}
    assert 0x038000 in ph_by_addr
    real_ph = ph_by_addr[0x038000]
    assert real_ph.offset1 == 0x008000
    assert real_ph.offset2 == 0x020000
    assert real_ph.offsets_plausible is True
    assert real_ph.inside_image_payload is False
    assert real_ph.bd_address == bytes.fromhex("24 BE 18 00 0C 5F")

    assert 0x022000 in ph_by_addr
    assert ph_by_addr[0x022000].inside_image_payload is True

    # SUOTA 分区识别
    part_by_addr = {p.address: p for p in result.partitions}
    assert set(part_by_addr.keys()) == {0x008000, 0x020000}

    good_part = part_by_addr[0x008000]
    assert good_part.code_size == 67964
    if used_real:
        assert good_part.classification == "original_v1107"
        assert good_part.header_crc32 == 0x022AF141
        assert good_part.crc_match is True
    else:
        assert good_part.crc_match is True

    bad_part = part_by_addr[0x020000]
    assert bad_part.classification == "bad_m_img"
    assert bad_part.code_size == 67960
    assert bad_part.header_crc32 == 0xBC974D7C
    assert bad_part.erase_sector_start == 0x020000
    assert bad_part.erase_sector_end == 0x020FFF

    assert result.erase_target is not None
    assert result.erase_target.address == 0x020000

    # CLI 输出验证
    rc = flash_an.main([str(dump_path)])
    assert rc == 0
    report = capsys.readouterr().out
    assert "0x038000" in report
    assert "0x008000" in report
    assert "0x020000" in report
    assert "0x020FFF" in report
    assert "严禁全片擦除" in report
    assert "Erase All" in report
    assert "_m.img" in report
    if used_real:
        assert "V1107" in report


def test_flash_analyze_clean_dump_has_no_erase_target() -> None:
    flash = bytearray(b"\xff" * FLASH_256KB)
    if REAL_FIRMWARE_PATH.is_file():
        img = REAL_FIRMWARE_PATH.read_bytes()
    else:
        payload = b"\x33" * 67964
        img = _make_suota_header(b"\x70\x51\xaa\x01", 67964, zlib.crc32(payload) & 0xFFFFFFFF) + payload
    flash[0x008000 : 0x008000 + len(img)] = img
    flash[0x038000 : 0x038020] = _make_product_header(offset1=0x008000, offset2=0xFFFFFFFF)

    result = flash_an.analyze_flash_dump(bytes(flash))
    assert len(result.bad_partitions) == 0
    assert result.erase_target is None
    report = flash_an.format_report(result)
    assert "未检测到已知坏固件" in report


def test_flash_analyze_truncated_bad_partition_still_flagged() -> None:
    flash = bytearray(b"\xff" * 0x10000)
    # 只放入 64 字节坏固件头，模拟文件截断
    bad_hdr = _make_suota_header(
        b"\x70\x51\xaa\x01",
        suota.BAD_FIRMWARE_CODE_SIZE,
        suota.BAD_FIRMWARE_CRC32,
    )
    flash[0x00E000 : 0x00E000 + len(bad_hdr)] = bad_hdr

    result = flash_an.analyze_flash_dump(bytes(flash))
    assert len(result.bad_partitions) == 1
    bp = result.bad_partitions[0]
    assert bp.truncated is True
    assert bp.erase_sector_start == 0x00E000
    assert bp.erase_sector_end == 0x00EFFF
    report = flash_an.format_report(result)
    assert "未同时检测到完好的原版正常分区" in report
    assert "0x00E000" in report
    assert "0x00EFFF" in report
