#!/usr/bin/env python3
"""打包本次静态 SDK 交付，不包含输入原件及大型工作副本。"""
from pathlib import Path
import hashlib,zipfile,shutil,json
ROOT=Path(__file__).resolve().parents[1]
imports=ROOT/'SDK/导入脚本';imports.mkdir(exist_ok=True)
for p in (ROOT/'工具/Il2CppDumper').glob('*.py'):
    shutil.copyfile(p,imports/p.name)
files=[ROOT/'README_静态SDK.md']
for folder in ['SDK','脚本','工具/Il2CppDumper']:
    files.extend(p for p in (ROOT/folder).rglob('*') if p.is_file())
for name in ['Il2CppDumper.log','SDK检查.json','GenericBlockMap.json','GenericBlocks.log','MetadataRecovery.json','ElfModules.log']:
    files.append(ROOT/'日志'/name)
files=sorted(set(files))
manifest=ROOT/'SDK_manifest.sha256'
lines=[]
for p in files:
    lines.append(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.relative_to(ROOT).as_posix())
manifest.write_text('\n'.join(lines)+'\n')
archive=ROOT/'迷你枪战_静态SDK.zip'
with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED,compresslevel=1,allowZip64=True) as z:
    for p in files+[manifest]:z.write(p,p.relative_to(ROOT).as_posix())
# 仅检查写出后的 ZIP 目录和条目数量，避免重复解压全量产物。
with zipfile.ZipFile(archive) as z:
    assert len(z.infolist())==len(files)+1
    assert z.getinfo('SDK/dump.cs').file_size==(ROOT/'SDK/dump.cs').stat().st_size
sha=hashlib.sha256(archive.read_bytes()).hexdigest()
(ROOT/'迷你枪战_静态SDK.zip.sha256').write_text(sha+'  '+archive.name+'\n')
print(json.dumps(dict(archive=str(archive),size=archive.stat().st_size,files=len(files)+1,sha256=sha),ensure_ascii=False,indent=2))