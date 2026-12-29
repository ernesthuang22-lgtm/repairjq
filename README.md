# repairjq — DA14585 电子价签修复工具集

针对 `NRF-000C5F`（MAC: `24:BE:18:00:0C:5F`，主板 `ESLS_DA14585_213_HLT_V4`，4.2 寸三色电子价签）的 Windows Python 3 修复工具集。完整硬件与协议规范见 [PROJECT_SPEC.md](PROJECT_SPEC.md)。

> **安全提醒**
> - 唯一允许刷入的原版恢复固件为 `firmware/BWR420_V1107.img`（68028 字节，SHA256 `7225d4b699c1cc841629270aa294b30a84801624547cfc3f5c883971b5d3b2db`）。
> - 使用 J-Link + SmartSnippets Toolbox 救砖时，**切勿全片擦除**！请先导出整片 Flash `.bin` 并用 `scripts/03_flash_analyze.py` 定位待擦除的单个 4KB 扇区。

## 目录结构

```text
repairjq/
├── firmware/
│   └── BWR420_V1107.img       # 原版恢复固件（严禁修改或删除）
├── logs/                      # BLE 诊断与刷写日志输出目录
├── scripts/
│   ├── 01_ble_diagnose.py     # 只读 BLE 诊断与 20 秒保活测试
│   ├── 02_suota_recover.py    # SUOTA 无线恢复原版固件（默认 --dry-run）
│   └── 03_flash_analyze.py    # J-Link 导出 Flash .bin 只读分析器
├── tests/
│   └── test_offline.py        # 离线单元测试
├── PROJECT_SPEC.md            # 硬件、固件与 SUOTA 协议规范
├── requirements.txt           # Python 依赖（bleak, pytest）
└── README.md
```

## Windows 一键拉取与环境准备（PowerShell）

首次克隆与安装依赖：

```powershell
git clone https://github.com/ernesthuang22-lgtm/repairjq.git
cd repairjq
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

后续一键更新代码并同步依赖：

```powershell
git pull origin main
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

> 若 PowerShell 提示禁止运行脚本，可先在当前会话执行：
> `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`

## 使用步骤

### 0. 运行离线单元测试（无需蓝牙或硬件）

```powershell
pytest -v
```

### 1. BLE 只读诊断（不写入任何特征值）

扫描 15 秒定位 `24:BE:18:00:0C:5F` / `NRF-000C5F`，打印 RSSI、MTU、`0000fef5` 服务特征列表，注册断开回调并静默保活 20 秒（每 2 秒打印连接状态，失败最多重试 2 次）。日志自动写入 `logs\01_diagnose_<时间戳>.log`。

```powershell
python scripts\01_ble_diagnose.py
```

### 2. SUOTA 无线恢复原版固件

先执行默认预演模式（`--dry-run`，仅校验固件与打印分块计划，**不会连接或写入设备**）：

```powershell
python scripts\02_suota_recover.py
```

确认只读诊断保活稳定、且预演校验通过后，显式传入 `--flash` 执行真实无线刷写。日志自动写入 `logs\02_suota_<时间戳>.log`：

```powershell
python scripts\02_suota_recover.py --flash
```

可选参数：
- `--firmware <路径>`：指定待校验镜像路径（默认 `firmware/BWR420_V1107.img`；若校验不符或命中坏固件特征会立即中止）。
- `--scan-timeout 15`：扫描超时秒数。
- `--notify-timeout 15`：等待 `SPOTA_SERV_STATUS` 通知的超时秒数。
- `--subpacket-delay 0.01`：20 字节子包发送间隔秒数（Windows BLE 若偶发丢包可适当调大至 `0.02`）。

### 3. 有线 J-Link 救砖辅助分析（仅定位 1 个待擦除扇区）

当无线 SUOTA 无法连接或中途断开导致无法启动时：
1. 使用 SmartSnippets Toolbox 连接 J-Link，**Read** 导出整片 SPI Flash 为 `.bin` 文件（例如 `flash_dump.bin`）。
2. 运行分析器（纯只读）：

```powershell
python scripts\03_flash_analyze.py C:\path\to\flash_dump.bin
```

3. 根据输出核对：
   - 哪个分区是原版正常分区（`V1107`，`code_size=67964`，`CRC32=0x022AF141`）
   - 哪个分区是异常分区（`_m.img`，`code_size=67960`，`CRC32=0xBC974D7C`）
   - 精确打印的 **1 个 4KB 扇区** 起止十六进制地址
4. 在 SmartSnippets Toolbox 中**仅选中该 4KB 扇区的起止地址执行单独擦除**，严禁点击 `Erase All` / 全片擦除。
