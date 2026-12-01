# MiniFire UDP [ECAPI 中转站](https://ecmod.zhake.win)的许愿编程生成

《迷你枪战精英》Android 版的 UDP 子追与协议研究项目，包含 Android 工具、Root 后端和离线分析脚本。通过 NFQUEUE 处理游戏的 IPv4 UDP 流量，识别玩家状态并编辑可靠流中的命中报告。

当前版本为 `0.15-list-state`，已完成实机验收。本版修复了变长列表导致后续状态漏读的问题。

## 怎么用

运行需要 Android 8.0+、ARM64、Root 和内核 NFQUEUE 支持。程序包含主动报文修改：插入命中候选、映射 Index，并编辑已有 ACE 请求的 `NeedTakeData2` 布尔字段。

构建使用 Linux / WSL2、JDK 17、Python 3.10+、Android SDK 35 / Build Tools 35.0.0，以及 `aarch64-linux-gnu-gcc`。先按[构建与使用](docs/BUILD.md)准备固定版本的两份配置表，再在仓库根目录执行：

```sh
python3 tools/check_release.py
python3 tools/build_android.py --sdk "$ANDROID_HOME" \
  --cc aarch64-linux-gnu-gcc --catalog-dir /path/to/catalog
```

APK 输出到 `build/dist/`。本仓库发布源码，构建所需的游戏派生配置需自行准备。

## 文档

- [构建与使用](docs/BUILD.md) · [实现原理](docs/ARCHITECTURE.md)
- [协议分析](docs/PROTOCOL.md) · [测试记录](docs/VALIDATION.md)
- [第三方工具与数据](THIRD_PARTY.md)

整个项目都通过 [ECAPI 中转站](https://ecmod.zhake.win)的许愿编程完成。

Copyright (C) 2026 cos30lll。源码与文档采用 [GPL-3.0-only](LICENSE)。
