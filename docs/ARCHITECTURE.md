# 实现原理

项目在 Root 后端与 Android Java 状态机之间处理游戏的 IPv4 UDP：解析玩家状态，在出站可靠流中插入实验性命中候选，并对入站已有 ACE 请求的 `NeedTakeData2` 布尔字段作等长编辑。v0.15 已完成实机验收，具体范围见[测试记录](VALIDATION.md)。

## 代码结构

| 路径 | 内容 |
| --- | --- |
| `app/src/main/` | Android Manifest、17 个 Java 文件 |
| `native/RootUdp.c` | ARM64 Root 后端、NFQUEUE、IPC 与规则清理 |
| `tools/` | APK 构建、配置表生成、发布文件检查 |
| `research/workspace/` | 固定样本的离线恢复、反汇编与协议分析脚本 |
| `SOURCE_BASELINE.json` | 原 v0.15 源码和输入的摘要映射 |
| `SOURCE_MANIFEST.json` | 当前公开文件清单与 SHA-256 |
| `CATALOG_INPUTS.json` | 构建所需两份配置表的大小与摘要 |

Java 文件位于 `app/src/main/java/local/minifire/root/`：

| 组件 | 职责 |
| --- | --- |
| `MainActivity` / `RootService` | 界面、前台服务、配置加载、Root 进程与日志 |
| `PacketEngine` | IPv4 UDP 检查、战斗流选择、待判决包管理、校验和重算 |
| `UtpCodec` | 会话 token、传输分层、坐标与本枪弹道观察、目标选择 |
| `PlayerRoster` / `RosterDeltaReader` | 对象身份、队伍、生命周期和变长状态字段读取 |
| `ReliableObserver` | 入站可靠流重组后的只读状态观察 |
| `ReliableEditor` | 出站批次重组、短暂等待、分段提交与重传缓存 |
| `InboundRequestStream` / `AceRequestEditor` | 已有 ACE 请求的等长字段编辑；运行路径使用前者逐段处理 |
| `HitEngine` | Shoot/Use/弹道关联、当前连接报告标定、候选与 Index 映射 |
| `ColdStartState` | 切枪、Use、客户端 Data2 与游戏时间输入 |
| `DamageCodec` / `Data2Codec` | 伤害读写、Data2 格式和内部 CRC 检查 |
| `GunCatalog` / `WeaponParts` | 静态配置加载及已确认配件准入 |
| `ServerDamageTrace` | 原报告、候选与服务端广播的有限窗口关联 |

## 运行流程

```text
MainActivity → RootService
                    ↕ 本地 abstract UNIX socket
               mf_root_udp
                    ↕ NFQUEUE 47071
            游戏 UID 的 IPv4 UDP
                    ↕
PacketEngine → UtpCodec → 状态观察 / 可靠流编辑
                    ↓
             原样、替换或丢弃判决
```

后端通过 `su` 启动。应用检查 IPC 对端为 Root，后端检查连接方的应用凭据。出站按游戏 UID 匹配，入站由 connmark 关联；TCP 保持直连。

规则使用专用链 `MFROOT01_OUT`、`MFROOT01_IN`，不清空系统链。运行目录与锁位于 `/data/local/tmp/迷你枪战/root-v02`，各版本共享，不能同时运行多个版本。路径中的 `v02` 是沿用的运行目录名。

`PacketEngine` 接受长度闭合且未分片的 IPv4 UDP，以坐标或身份消息识别战斗流，不固定服务器地址。未知流和不支持的封装原样放行。替换包会重算 IPv4 总长、UDP 长度及两层校验和。

## IPC v2

后端帧为大端 `frameLength`，随后是 `kind`、4 字节 `packetId` 和原 IP 包。`kind=0/1` 分别表示入站/出站；`kind=2` 是本地定时事件，帧长 5、ID 为 0，不发送网络数据。

回复包含大端条目数，每项为原 `packetId`、action、大端数据长度及可选替换包。action 0 原样、1 替换、2 丢弃。ID 保持现有内核 ID 字节表示，Java 通过 `reverseBytes` 配合 C 端，不能与业务字段统一改成同一字节序。

一次回复可以释放多个真实待判决包。Java 上限 128 项，后端上限 192 项；未知 ID、无效长度或非法 action 会终止当前处理。存在待判决包时，后端空闲轮询约 5ms 发一次本地定时事件，用于释放到期的射击批次。

## 可靠流与重传

出站 `ReliableEditor` 必须从当前连接序号 0 开始，按 16 位序号重组，完整长度队列闭合后才交给 `HitEngine`。错过开头的连接保持透传，需要重新进入连接。

完整射击批次可短等本枪弹道，期限为 25ms；新弹道或本地定时事件会唤醒。首次业务变换只执行一次，恢复等待时只补尚未完成的候选，避免再次推进 Use、Data2 或 Index。线程挂起会使实际墙钟等待超过设定期限。

提交时按原序号切回，新增数据只使用最后一段的 MTU 余量，不创建新的可靠序号。首次结果缓存后，同序号重传复用相同字节；原分段尚未提交时，重复副本先丢弃，避免提前泄漏旧载荷。暂停编辑仍保留已有序号的重传映射。

入站分为两条路径：`ReliableObserver` 完整重组后读取身份与状态；`InboundRequestStream` 对 ACE 字段逐段等长编辑并立即判决，避免大型初始化消息等待整批时阻碍 ACK 和后续分段。

未编辑会话遇到可恢复的重组问题可退回透传。已编辑流出现载荷冲突、超限或严重失同步会停止，不能直接退回旧字节继续连接。

## 停止与异常

后端使用单例锁、IPC 限时、SIGPIPE 处理、NFQUEUE fail-open/queue-bypass 和独立看门狗限制异常影响。正常停止撤销项目入口和专用链，界面另有应急清理入口。GSO、截断和未知包采用原样放行策略。

这些机制不保证异常终止时零丢包：已编辑的待判决包可能被丢弃。界面显示停止或候选计数增长，分别不能证明规则清理完成或服务端实际扣血。协议字段和研究入口见[协议与离线研究](PROTOCOL.md)。
