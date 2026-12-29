# DA14585 电子价签修复项目规范（PROJECT_SPEC）

本文档记录目标硬件、原版恢复固件、已知坏固件特征及 SUOTA BLE 协议铁律。所有脚本与人工操作均必须严格遵守本规范。

## 1. 目标硬件信息

| 项目 | 参数 |
| --- | --- |
| 设备广播名 | `NRF-000C5F` |
| 设备 MAC 地址 | `24:BE:18:00:0C:5F` |
| 主板丝印 | `ESLS_DA14585_213_HLT_V4` |
| 屏幕规格 | 4.2 寸 400×300 红白黑三色电子纸 |
| 主控芯片 | Dialog / Renesas DA14585（外挂 SPI Flash，支持双分区 SUOTA 启动） |

## 2. 固件校验铁律

### 2.1 原版恢复固件（唯一允许刷入）

- 路径：`firmware/BWR420_V1107.img`
- 文件大小：`68028` 字节（`0x000109BC`）
- SHA256：`7225d4b699c1cc841629270aa294b30a84801624547cfc3f5c883971b5d3b2db`
- SUOTA 镜像头（64 字节，小端序）：
  - 前 4 字节（`signature + validflag + imageid`）：`70 51 AA 01`
  - `code_size`（偏移 `0x04..0x08`，uint32 LE）：`67964`（`0x0001097C`）
  - `CRC32`（偏移 `0x08..0x0C`，uint32 LE，对 `data[64:64+code_size]` 计算标准 IEEE CRC32）：`0x022AF141`
- 全文件字节异或（XOR）：`0x43`
- SUOTA 推送总长度（原始镜像 + 末尾 1 字节 XOR）：`68029` 字节
- 分块策略（每块 244 字节）：`278` 块 × `244` 字节 + 末块 `197` 字节 = `279` 块

> **铁律**：严禁修改、删除或覆盖 `firmware/BWR420_V1107.img`。无线恢复脚本在连接设备前必须强校验大小、SHA256、头魔数、`code_size`、`CRC32` 与 `XOR`，任意一项不符立即中止。

### 2.2 已知坏固件特征（仅用于识别定位，严禁刷入）

- SUOTA 头前 4 字节：`70 51 AA 01`
- `code_size`：`67960`（`0x00010978`）
- `CRC32`：`0xBC974D7C`
- 典型文件名：含 `_m.img` 后缀的异常改版固件

> **铁律**：以上特征仅用于 `scripts/02_suota_recover.py` 拦截防误刷，以及 `scripts/03_flash_analyze.py` 在整片 SPI Flash 转储中定位异常分区。

## 3. SUOTA BLE 服务与特征 UUID

服务 UUID：`0000fef5-0000-1000-8000-00805f9b34fb`

| 特征名称 | UUID | 操作方式与协议约定 |
| --- | --- | --- |
| `SPOTA_MEM_DEV` | `8082caa8-41a6-4021-91c6-56f9b954cc34` | uint32 小端：SPI Flash 自动选区写 `0x13000000`；结束校验 `END` 写 `0xFE000000`；重启 `REBOOT` 写 `0xFD000000` |
| `SPOTA_GPIO_MAP` | `724249f0-5ec3-4b5f-8804-42345af08651` | uint32 小端：写入 `0x05060300` |
| `SPOTA_PATCH_LEN` | `9d84b9a3-000c-49d8-9183-855b673fda31` | uint16 小端：当前分块字节长度（常规块 `244`，末块 `197`） |
| `SPOTA_PATCH_DATA` | `457871e8-d516-4ca1-9116-57d0b17b9cb2` | 按 `20` 字节子包使用 `write-without-response` 写入，避免 Windows BLE 丢包 |
| `SPOTA_SERV_STATUS` | `5f78df94-798c-46f5-990a-b3eb6a065c88` | `notify`：`0x10` 为 `IMG_STARTED`；每块及 `END` 后严格等待 `0x02`（`CMP_OK`） |

### 3.1 `SPOTA_SERV_STATUS` 常见状态码

| 状态码 | 宏名 | 中文含义 |
| --- | --- | --- |
| `0x01` | `SRV_STARTED` | 服务已启动 |
| `0x02` | `CMP_OK` | 操作完成成功 |
| `0x03` | `SRV_EXIT` | 服务已退出 |
| `0x04` | `CRC_ERR` | CRC32 校验错误 |
| `0x05` | `PATCH_LEN_ERR` | 分块长度错误 |
| `0x06` | `EXT_MEM_WRITE_ERR` | 外部 SPI Flash 写入错误 |
| `0x07` | `INT_MEM_ERR` | 内部存储错误 |
| `0x08` | `INVAL_MEM_TYPE` | 无效的存储设备类型 |
| `0x09` | `APP_ERROR` | 应用程序错误 |
| `0x10` | `IMG_STARTED` | 镜像传输已启动 |
| `0x11` | `INVAL_IMG_BANK` | 无效的镜像分区编号 |
| `0x12` | `INVAL_IMG_HDR` | 无效的镜像头 |
| `0x13` | `INVAL_IMG_SIZE` | 无效的镜像大小 |
| `0x14` | `INVAL_PRODUCT_HDR` | 无效的 Product Header |
| `0x15` | `SAME_IMG_ERR` | 镜像与当前相同 |
| `0x16` | `EXT_MEM_READ_ERR` | 外部 SPI Flash 读取错误 |

## 4. SPI Flash 分区结构与有线救砖原则

- 扇区对齐粒度：`4096` 字节（`0x1000`）。
- Product Header 签名：`0x70 0x52`（偏移 `0x04` 为 `offset1`，偏移 `0x08` 为 `offset2`）。
- SUOTA 镜像分区签名：`0x70 0x51 0xAA`（第 4 字节为 `imageid`，偏移 `0x04` 为 `code_size`，偏移 `0x08` 为 `CRC32`，偏移 `0x40` 起为固件载荷）。
- **有线救砖铁律**：在 SmartSnippets Toolbox 中**严禁全片擦除（Erase All）**！必须先导出整片 SPI Flash `.bin`，运行 `scripts/03_flash_analyze.py` 定位异常分区（`_m.img`），仅单独擦除该异常分区头部所在的 **1 个 4KB 扇区**（起止地址由脚本精确给出），使 Bootloader 自动回退到完好的原版 `V1107` 分区。

## 5. 工具安全边界

- `scripts/01_ble_diagnose.py`：严格只读，绝不向任何特征值写入，也不订阅 CCCD。
- `scripts/02_suota_recover.py`：默认 `--dry-run` 预演模式，必须显式传入 `--flash` 才会连接设备并写入；仅接受通过完整强校验的 `BWR420_V1107.img`。
- `scripts/03_flash_analyze.py`：纯本地只读分析，不修改传入的 Flash `.bin` 文件。
