#!/usr/bin/env python3
"""重现本次三份配件配置的静态提取；仅解包固定本地APK，不执行Lua或游戏。"""
from pathlib import Path
from zipfile import ZipFile
import json
import UnityPy
from ExtractWeaponConfig import ROOT,decrypt,parse,literal_records

OUTPUT=ROOT/'协议分析/资料/配置'
WANTED={'GunCustomiazations','Scopes','AttributeParameters'}
OUTPUT.mkdir(parents=True,exist_ok=True)
missing={name for name in WANTED if not (OUTPUT/(name+'.bin')).exists()}
if missing:
    with ZipFile(ROOT.parent/'minifire.apk') as archive:
        env=UnityPy.load(archive.read('assets/AssetBundles/android/gameconfiglua32.ab'))
    for obj in env.objects:
        if obj.type.name!='TextAsset':continue
        asset=obj.read()
        if asset.m_Name not in missing:continue
        payload=asset.m_Script.encode('utf-8','surrogateescape') if isinstance(asset.m_Script,str) else bytes(asset.m_Script)
        (OUTPUT/(asset.m_Name+'.bin')).write_bytes(payload)
for name in sorted(WANTED):
    raw=(OUTPUT/(name+'.bin')).read_bytes()
    rows=literal_records(parse(decrypt(raw)))
    (OUTPUT/(name+'.records.json')).write_text(json.dumps(rows,ensure_ascii=False,indent=2))
    print(name,'records',len(rows),'mode=static-only')