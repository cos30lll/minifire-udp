#!/usr/bin/env python3
"""仅核对公开源码清单/基线/语法和常见误提交；不编译业务、不运行研究脚本或网络操作。"""
from pathlib import Path
import argparse,ast,hashlib,json,re,sys
ROOT=Path(__file__).resolve().parents[1]
IGNORED={'build','dist','.git','.venv','.gradle','__pycache__'}
FORBIDDEN={'.keystore','.jks','.pem','.key','.p12','.pcap','.pcapng','.apk','.so','.dll','.dex','.class','.log','.idsig'}
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def files():
    return sorted(p for p in ROOT.rglob('*') if p.is_file() and not any(x in IGNORED for x in p.relative_to(ROOT).parts) and p.name!='SOURCE_MANIFEST.json')
def main():
    sys.stdout.reconfigure(encoding='utf-8')
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--refresh-manifest',action='store_true',help='仅在人工审核diff后显式更新清单，不解除原业务基线要求');args=parser.parse_args()
    selected=files();errors=[];warnings=[]
    baseline=json.loads((ROOT/'SOURCE_BASELINE.json').read_text(encoding='utf-8'))
    for row in baseline['source_mapping']:
        if row['packaged'].startswith('repo/'):
            p=ROOT/row['packaged'][5:]
            if not p.is_file() or sha(p)!=row['sha256']:errors.append('业务基线发生变化：'+str(p.relative_to(ROOT)))
    for p in selected:
        name=p.relative_to(ROOT).as_posix()
        if p.suffix.lower() in FORBIDDEN or p.name.startswith('.env') or p.name in ('global-metadata.dat','local.properties','mf_root_udp'):errors.append('禁止公开的文件：'+name)
        if p.suffix=='.py':
            try:ast.parse(p.read_text(encoding='utf-8-sig'),filename=name)
            except (SyntaxError,UnicodeError) as e:errors.append('Python语法：'+name+':'+str(e))
        if p.suffix.lower() in ('.md','.txt','.java','.c','.py','.json','.yml','.yaml'):
            text=p.read_text(encoding='utf-8-sig')
            if re.search(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bgh[pousr]_[A-Za-z0-9]{30,}\b|github_pat_[A-Za-z0-9_]{50,}',text):errors.append('疑似私钥/访问令牌：'+name)
    expected={p.relative_to(ROOT).as_posix():dict(bytes=p.stat().st_size,sha256=sha(p)) for p in selected}
    manifest=ROOT/'SOURCE_MANIFEST.json'
    if args.refresh_manifest and not errors:manifest.write_text(json.dumps(expected,ensure_ascii=False,indent=2)+'\n',encoding='utf-8',newline='\n')
    if not manifest.exists():errors.append('缺少SOURCE_MANIFEST.json，请审核后显式--refresh-manifest')
    elif json.loads(manifest.read_text(encoding='utf-8'))!=expected:errors.append('源码清单缺失/多余或哈希变化；先审核diff，不要盲目改清单')
    if not (ROOT/'LICENSE').is_file():warnings.append('正式LICENSE尚未选择；不能宣称已完成开源许可')
    result=dict(status='PASS' if not errors else 'FAIL',repo_files=len(selected)+(1 if manifest.exists() else 0),baseline_version=baseline['version'],errors=errors,warnings=warnings,scope='仅本次发布文件检查；不运行游戏/后端、不证明命中效果；不是完整秘密扫描')
    print(json.dumps(result,ensure_ascii=False,indent=2));return 1 if errors else 0
if __name__=='__main__':sys.exit(main())
