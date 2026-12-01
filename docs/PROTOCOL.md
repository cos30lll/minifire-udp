# 协议与离线研究

本文记录 v0.15 使用的固定样本、解析方法和已知边界。游戏原件、SDK 导出、配置记录、抓包和会话日志不随仓库提供；v0.15 已完成实机验收，验证范围见[测试记录](VALIDATION.md)。本地解析、CRC 和候选计数仍需与实际效果区分。

## 固定样本

| 输入 | SHA-256 |
| --- | --- |
| ARM64 `libil2cpp.so` | `1579ca86f1e15215e9a78ef154454d80ced27c7f69bf8fa8bfc569855711e77c` |
| `global-metadata.dat` | `c08d9e91274e3b543876c519618667916e3f5186e7fe7f9d25aca99de26a5e6f` |

下文的 RVA、网络字段号和 hash 仅对应此构建。文件偏移、RVA、对象字段偏移、网络字段号分别使用；导出的类声明和 DummyDll 不包含真实方法体。

## 离线研究入口

研究脚本保留原相对目录。除 Python 3 外，按使用路径准备 .NET 8、[Il2CppDumper 6.7.46](https://github.com/Perfare/Il2CppDumper)、capstone、UnityPy、cryptography 和 OpenSSL。构建 APK 所需环境另见[构建与使用](BUILD.md)。

在仓库根目录准备工作区，将有权使用的固定输入放在 `research/workspace/libil2cpp.so`、`research/workspace/global-metadata.dat`，Il2CppDumper 运行文件与 `config.json` 放在 `工具/Il2CppDumper/`：

```sh
WS="$PWD/research/workspace"
mkdir -p "$WS/日志" "$WS/中间文件" "$WS/SDK" "$WS/工具/Il2CppDumper"
sh "$WS/脚本/重新导出.sh"
```

入口依次运行 `RecoverMetadata`、`FindGenericBlocks`、`PrepareElf`、Il2CppDumper、`VerifySdk`。`RecoverMetadata.py` 会修改本地工具副本的 `config.json`，关闭交互等待。`PackageSdk.py` 是旧 SDK 归档辅助脚本，还依赖研究侧 README 等本地文件，不是仓库发布入口。

样本恢复过程包括 metadata 周期区域 XOR `0x66`，ELF ARM64 RELA 应用，以及 `.rodata` 周期区域 XOR `0x3e` 和块重排。metadata 首段的高熵变换未完整恢复，工作副本通过关闭字面量索引表计数导出类型；这不是无损还原。`.rodata` 的来源排列为 `[5,4,6,3,7,1,0,2]`，由 `日志/GenericBlockMap.json` 校准。

`.text` 还存在周期 XOR 和局部重排。`协议分析/脚本/Disasm.py` 只在内存副本中解码，结合方法声明标注反汇编；未校准页仍可能给出错误函数。下列页映射已写入脚本，均使用 XOR `0x3e`：

| 目标 RVA 页 | 原 SO 来源页 | 校准对象 |
| --- | --- | --- |
| `0x278e000` | `0x274e000` | 生死、状态、免疫 getter |
| `0x1ece000` | `0x1efe000` | Offline、AI、Invincible getter |
| `0x47fe000` | `0x482e000` | 消耗品、装备、状态 Reader/Writer |
| `0x28a0000` | `0x2840000` | 颜色、Extend 存在位 |
| `0x53ce000` | `0x53fe000` | WeaponKill、Strop 字段 |

```sh
python3 "$WS/协议分析/脚本/Disasm.py" 57491c4:0xc00 47fddb4:0x1dc
```

先核对入口、相邻方法、字段访问和调用目标，再恢复 Reader 顺序、存在位与真实报文边界。重点对象为 `AttackDamageInfo.NetworkSerialize`、`UniqueInfo`、`AttackVerifiInfo`、`NetPlayerData2` 变量注册和 `NetworkList.ReadDelta`。

已有本地捕获可按目录运行：

```sh
BASE="$WS/抓包/<本地捕获目录>"
python3 "$WS/抓包/脚本/AnalyzePcap.py" "$BASE"
python3 "$WS/抓包/脚本/DecodeBattle.py" "$BASE"
python3 "$WS/抓包/脚本/ExportBullet.py" "$BASE"
```

`DecodeBattle.py` 依赖本地 SDK 的主程序集声明。`DecodeDamageReadOnly.py`、`CorrelateDamageReadOnly.py` 中仍有固定捕获目录名，换输入需在本地副本调整 `CAPTURE`。`ProtocolOffline.py` 的多种显式模式用于离线分析，不表示运行期支持所有封装或密文。

## 传输与消息

```text
IPv4 → UDP → UTP 头与连接 token → pipeline
     → 分片 / 顺序 / 可靠流 → 长度队列 → batch
     → NamedMessage → 玩家 ID、消息 hash → 业务结构
```

`UtpCodec` 识别 `04 02` 数据头，字节 2～9 为连接 token，字节 10 为 pipeline。pipe 1/2 处理完整分片标记；pipe 3 使用 16 位序号，数据从偏移 23 开始。仅在两侧队列与 batch 完整闭合时拆分聚合记录。

队列用小端 int32 长度，batch 以 u16 消息数开头。消息 type 先按 1 个低位长度位读取，再解 ZigZag；消息长度使用 2 个低位长度位。它们与 `ByteUnpacker.ReadUInt32Packed` 是不同编码。NamedMessage 的前缀和玩家 ID 偏移随方向变化。

| 消息 | Hash |
| --- | --- |
| Transform / 弹道 TargetPos | `0x21d5f75b` / `0x55fecae6` |
| Shoot / UseOnce / ChangeWeapon | `0xfb287da3` / `0xef8d82d4` / `0xe19c71fe` |
| 客户端单条 / 多条伤害 | `0xf7bc9c42` / `0x39ca3bd4` |
| 服务端 AttackDamageInfo | `0xbc899ad4` |
| Dead / Reborn | `0x131bfc6a` / `0x3d53b556` |

## 身份、坐标与状态

数据 Prefab 为 `0xac627087`，玩家 Prefab 为 `0x4bbc580c`。`PlayerRoster` 通过唯一 `owner + playerId` 关联两类对象，再映射网络玩家 ID。本端由出站 Transform 来源确认，敌我由 TeamId 判断。

压缩 Vector 用 flags 指定各轴符号与非零幅值，幅值 u16 除以 20；水平旋转为有符号 int16 除以 10 度。坐标超过 1200ms 不参与选目标。本枪方向来自 TargetPos，并非持续相机视角；动画俯仰与第三人称相机的研究没有合入完整 FOV 实现。

普通模式的网络字段布局由名称排序、模式过滤、Spawn 长度及原生 Reader 交叉确定：

| 区域 | 字段号 |
| --- | --- |
| Root / ActivityCollege | 0～40 / 41 |
| Battle / DataRecord / Package | 42～56 / 57～59 / 60～66 |
| Animator / Buffer / Info | 67～73 / 74～85 / 86～95 |
| Skill / State | 96～107 / 108～115 |
| Hp / MaxHp | 47 / 52 |
| Invincible / IsOffLine / Status | 111 / 113 / 114 |

Spawn 使用显式 u16 长度槽，空权限槽可为 0；状态准入要求 111、113、114 均为合法的一字节值。Status 的 Active=2、Dead=3。v0.15 将布局识别与初始 Hp/MaxHp 数值解耦，零或空初值不再阻断后续状态识别。

生命周期按入站顺序采用明确 Status 或生死事件，同代或更新的零 Hp 排除目标；正 Hp 和坐标不能单独令其复活。明确的 `IsDead=true` 会立即标死。

v0.15 的主要修复是跨过已恢复的变长 Delta 读取后续状态。`NetworkList` 为 u16 事件数加逐项 byte 事件：0 加值，1 按 int32 索引插入，2 按值删除，3 按索引删除，4 按索引替换，5 清空，6 全量 u16 数量及条目。条目按各自 Reader 消费，不能在内容中搜索状态字段特征。

数量的 packed uint 首字节 ≤`0xf0` 时为单字节，`0xf1`～`0xf8` 再读一字节，更大值按首字节减 `0xf7` 读取 2～4 字节。Consumable Reader 对同一 bit 2 的两次测试按原生读取结果保留。未知字段、未恢复条目或截断会停止读取；字段 63、非空的未恢复 ActivityCollege 和 116 等仍可能阻断。

## 射击关联与候选

`HitEngine` 按当前连接的 Shoot、紧随其后的 UseOnce 和本枪 TargetPos 关联输入。Shoot 与 Use 是独立计数，不要求相等。射击窗口 200ms，完整可靠批次最多短等 25ms，传输安排见[实现原理](ARCHITECTURE.md)。

目标需具备敌方身份、明确存活、非明确无敌或离线及新鲜坐标，并在 100 米内的前半球；优先取与本枪方向夹角最小者。起点高度约 +1.28 米、目标身体点约 +1.0 米属于实验近似，没有实现遮挡检测或完整碰撞体。

伤害结构先读颜色和 uint32 存在位，再按位读取 WeaponInfo、UniqueInfo、VerifiInfo、GunVerifiInfo、OtherInfo 等。客户端单条带来源 u16，多条另含 int32 数量；服务端广播无客户端来源前缀，另有 Result。FirePos、HitPos、FromPos、ToPos 与 FireDirection 不能混用。参考 Reader RVA 为 `0x2b6af44`、`0x47cbb38`、`0x2b6cc24`，使用前仍需校准代码页。

模板取自当前连接中同武器、同目标、约 2 秒内的自然报告。自然报告保留目标、部位、几何与伤害；候选插入后的 Index 单独单调映射。冷启动路径使用当前切枪、Use、Data2、Tick 与静态配置，只支持已确认的普通单弹丸即时枪，拒绝未知属性、非空颜色、扩展武器及未恢复配件倍率。当前确认不改变数值属性的普通红点 8、全息 9 可用；完整技能、护甲和状态倍率尚未重建。

Data2 来自游戏客户端自身，工具只检查 64 字节大写 ASCII 十六进制格式及内部 CRC。`ColdStartState` 从本连接上报或自然伤害附加值中缓存数据；3500ms 是本地新鲜度窗口，不是已证明的服务端 TTL。入站路径将已有 ACE 请求的 `NeedTakeData2` 从 0 置 1，让客户端自行取值；这会修改网络消息，不能据此宣称反作弊绕过。

Use 的 float 秒先以 float 乘 1000 再截断。5 秒内优先使用自然报告的 server−client 时间映射，否则由稳定 Tick 外推，Android 墙钟不能直接替代游戏 ServerTime。

`ServerDamageTrace` 在约 3 秒、256 项窗口内按身份、武器、部位、伤害浮点位和 FirePos/HitPos 唯一关联广播。广播缺少客户端 UniqueInfo/Index，歧义不强配；`AttackRes`、正 final 值、CRC 或候选计数均不能单独证明目标实际扣血。
