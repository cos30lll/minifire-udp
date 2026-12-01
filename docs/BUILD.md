# 构建与使用

## 环境与版本

| 项目 | 要求 |
| --- | --- |
| 构建系统 | Linux 或 WSL2，建议 Ubuntu 24.04 |
| 编译工具 | JDK 17、Python 3.10+、`aarch64-linux-gnu-gcc` |
| Android SDK | Platform 35、Build Tools 35.0.0，使用 Linux 版工具 |
| 运行设备 | Android 8.0+（API 26）、ARM64、Root、内核支持 NFQUEUE |
| 游戏包名 | `com.miniworldroyale.sparkgame` |
| 应用包名 / 版本 | `local.minifire.root` / `0.15-list-state`（versionCode 15） |

协议和配置针对固定游戏构建，样本指纹见[协议分析](PROTOCOL.md)。已有完整构建记录来自 ARM64 Linux；x86_64 Linux / WSL2 尚无完整构建记录，原生 Windows 和 macOS 不受构建入口支持。

准备工具：

```sh
sudo apt update
sudo apt install openjdk-17-jdk python3 gcc-aarch64-linux-gnu
sdkmanager "platforms;android-35" "build-tools;35.0.0"
export ANDROID_HOME="$HOME/Android/Sdk"
```

`sdkmanager` 由 Android 官方 command-line tools 提供。WSL 中应安装 Linux 版 SDK。

## 准备配置

完整构建需要 `gun-catalog.tsv` 和 `weapon-parts.tsv`。两份表来自固定游戏 APK，未随仓库分发；大小和 SHA-256 记录在 [CATALOG_INPUTS.json](../CATALOG_INPUTS.json)。

若已有对应的配置记录，可生成两份表：

```sh
python3 tools/build_catalog.py \
  --config-dir /path/to/config-records \
  --output build/catalog
```

输入目录包含四份 UTF-8 JSON：

- `GunWeapon.records.json`
- `GunLevel.records.json`
- `GunCustomiazations.records.json`（沿用原字段拼写）
- `Scopes.records.json`

提取这些记录需要自行提供有权使用的固定版本游戏 APK，以及相应研究环境。恢复配置的流程见[协议分析](PROTOCOL.md)。预期输出为 4452 条枪械等级记录和 123 条配件记录；构建器会进一步检查两份表的哈希。

## 构建与签名

在仓库根目录执行：

```sh
python3 tools/check_release.py
python3 tools/build_android.py \
  --sdk "$ANDROID_HOME" \
  --cc aarch64-linux-gnu-gcc \
  --catalog-dir build/catalog
```

若使用自己保存的两份 TSV，将 `--catalog-dir` 改为对应目录。程序直接编译 C 和 Java，再生成 DEX、资源包并签名，不依赖 Gradle。

| 输出 | 内容 |
| --- | --- |
| `build/dist/minifire-udp-root-v0.15-local-build.apk` | 本地签名 APK |
| `build/dist/build-result.json` | 构建信息与摘要 |
| `build/dist/*.sha256` | APK 校验值 |
| `build/build.log` | 编译及签名日志 |

默认生成 `build/development.keystore`，仅用于本地开发。此签名与原设备成品不同，不能直接覆盖原签名安装。需要自己的签名时，在本地设置 `MINIFIRE_KEYSTORE_PASSWORD` 环境变量，再指定签名库和别名：

```sh
python3 tools/build_android.py --sdk "$ANDROID_HOME" \
  --catalog-dir build/catalog \
  --keystore /path/outside/repo/release.jks --alias your-alias
```

签名库和密码应保存在仓库外。APK 内置静态链接后端，向他人分发成品前需处理[运行时及配置许可](../THIRD_PARTY.md)。

## 设备使用

1. 安装自己构建的 APK，退出游戏并关闭旧 VPN。
2. 打开工具，点击“一键启动（Root，无 VPN）”并授予 Root 权限。
3. 等待“Root 已运行”，再手动进入有权测试的房间。中途启动可能错过可靠流起点或队伍信息，需要重新建立连接。
4. 结束时点击“立即停止并撤销本工具规则”。“暂停命中候选”会保留当前连接的可靠映射，不等于停止服务。

各版本共用后端锁、队列和规则，不能同时运行。正常停止失败时，可在服务退出后点击“应急清理”；异常退出仍可能短时丢包。

界面计数和伤害广播仅供观察，实际效果及限制见[测试记录](VALIDATION.md)。导出的日志可能含玩家或连接信息，分享前请自行检查内容。

## 常见问题

| 情况 | 检查方式 |
| --- | --- |
| 配置缺失或哈希不符 | 核对固定版本输入，按原流程重新提取，不使用空表或其他版本配置 |
| C 编译失败 | 检查 `aarch64-linux-gnu-gcc -dumpmachine` 和 ARM64 静态目标库 |
| APK 无法覆盖安装 | 核对签名；保留旧应用及数据，再自行决定安装方式 |
| 可靠流提示起点缺失 | 先启动工具，再重新进入连接 |
| 候选计数增长但没有效果 | 核对游戏版本、配置和连接起点，保留具体表现及日志；计数不代表目标扣血 |
