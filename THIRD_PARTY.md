# 第三方工具与数据

本仓库源码和文档由 cos30lll 以 [GPL-3.0-only](LICENSE) 发布。游戏内容、第三方工具及编译器运行时各自遵循原许可。

## 代码与构建工具

Java 使用 Android 平台 API，未打包第三方 Java 库；C 通过 Linux UAPI / Netlink 使用 NFQUEUE，不依赖 libnetfilter_queue。构建工具为 Python、JDK、Android SDK 和 GCC，仓库不包含这些工具本体。

后端采用 GCC / glibc 静态链接。分发 APK 或 ELF 时，需要根据实际工具链提供对应运行时许可、源码或获取方式，以及适用的重链接材料。相关条件包括 glibc 的 LGPL 和 GCC Runtime Library Exception；项目的 GPL 许可不能代替这些材料。本次仅发布源码。

## 游戏派生数据

构建所需两份 TSV 和四份配置记录来自固定游戏 APK，需自行准备，未随仓库公开。项目许可不授予游戏配置、资源、商标或其他游戏内容的再分发权。

游戏 APK、SO、metadata、SDK Dump、抓包和实际会话日志均未包含在仓库中。文档中的类型名、RVA 和哈希用于说明固定样本的研究结果。

## 可选研究工具

研究脚本可能使用 [Il2CppDumper 6.7.46](https://github.com/Perfare/Il2CppDumper)、capstone、UnityPy、cryptography、OpenSSL 和 .NET。它们需单独安装并遵守各自许可，未作为本项目源码打包。具体输入和目录要求见[协议分析](docs/PROTOCOL.md)。
