#!/bin/sh
# 仅运行本地静态解析器，不启动、附加或调用游戏。
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd) || exit 1
export PYTHONDONTWRITEBYTECODE=1
export DOTNET_ROLL_FORWARD=Major
export DOTNET_GCHeapHardLimit=0xC0000000
export DOTNET_gcServer=0
python3 "$ROOT/脚本/RecoverMetadata.py" > "$ROOT/日志/RecoverMetadata.log" 2>&1 || exit 1
python3 "$ROOT/脚本/FindGenericBlocks.py" > "$ROOT/日志/GenericBlocks.log" 2>&1 || exit 1
python3 "$ROOT/脚本/PrepareElf.py" > "$ROOT/日志/ElfModules.log" 2>&1 || exit 1
dotnet "$ROOT/工具/Il2CppDumper/Il2CppDumper.dll" "$ROOT/中间文件/libil2cpp.relocated.so" "$ROOT/中间文件/global-metadata.recovered.dat" "$ROOT/SDK" < /dev/null > "$ROOT/日志/Il2CppDumper.log" 2>&1 || exit 1
# Il2CppDumper 出错时也可能返回 0，必须另外检查最后一个导出阶段。
grep -q 'Generate dummy dll' "$ROOT/日志/Il2CppDumper.log" || exit 1
grep -q 'Exception:' "$ROOT/日志/Il2CppDumper.log" && exit 1
python3 "$ROOT/脚本/VerifySdk.py" > "$ROOT/日志/VerifySdk.log" 2>&1 || exit 1
printf '静态 SDK 已导出：%s/SDK\n' "$ROOT"