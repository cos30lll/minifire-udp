#!/usr/bin/env python3
"""电脑Linux/WSL便携构建：只编译Java/C及签名，不安装APK、不运行后端、不改业务源码。"""
from pathlib import Path
import argparse,hashlib,json,os,platform,shutil,struct,subprocess,zipfile

ROOT=Path(__file__).resolve().parents[1]
def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk',type=Path,default=os.environ.get('ANDROID_HOME') or os.environ.get('ANDROID_SDK_ROOT'))
    parser.add_argument('--cc',default='aarch64-linux-gnu-gcc')
    parser.add_argument('--catalog-dir',type=Path,required=True)
    parser.add_argument('--work-dir',type=Path,default=ROOT/'build')
    parser.add_argument('--keystore',type=Path)
    parser.add_argument('--alias',default='development')
    parser.add_argument('--ks-pass-env',default='MINIFIRE_KEYSTORE_PASSWORD')
    args=parser.parse_args()
    if platform.system()!='Linux':parser.error('本入口支持Linux/WSL2；Windows请在WSL内运行，不冒称原生Windows构建已验证')
    if args.sdk is None:parser.error('用--sdk或ANDROID_HOME指定Android SDK')
    sdk=args.sdk.expanduser().resolve();tools=sdk/'build-tools/35.0.0';android=sdk/'platforms/android-35/android.jar'
    for path in [android,tools/'aapt2',tools/'d8',tools/'apksigner']:
        if not path.exists():parser.error('缺少Android SDK工具：'+str(path))
    for name in ['java','javac','keytool',args.cc]:
        if not shutil.which(name):parser.error('缺少工具：'+name)
    triple=subprocess.check_output([args.cc,'-dumpmachine'],text=True).strip()
    if not triple.startswith('aarch64') or 'linux' not in triple:parser.error('后端必须用aarch64-linux编译器，当前='+triple)
    expected=json.loads((ROOT/'CATALOG_INPUTS.json').read_text(encoding='utf-8'))
    catalog=args.catalog_dir.expanduser().resolve()
    for name,info in expected.items():
        if not (catalog/name).is_file() or digest(catalog/name)!=info['sha256']:parser.error('配置缺失/不是固定版本：'+name)
    work=args.work_dir.expanduser().resolve();work.mkdir(parents=True,exist_ok=True)
    # 只清理本入口拥有的两个编译目录，不删除用户工程或签名库。
    for name in ['classes','dex']:
        directory=work/name
        if directory.exists():shutil.rmtree(directory)
        directory.mkdir()
    assets=work/'assets';assets.mkdir(exist_ok=True)
    for name in expected:shutil.copy2(catalog/name,assets/name)
    temp=work/'tmp';temp.mkdir(exist_ok=True);env=os.environ.copy();env['TMPDIR']=str(temp)
    log_path=work/'build.log'
    with log_path.open('w',encoding='utf-8') as log:
        def run(command,timeout=120):
            command=list(map(str,command));log.write('$ '+' '.join(command)+'\n');log.flush()
            result=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT,env=env,timeout=timeout)
            log.write('exit='+str(result.returncode)+'\n');log.flush()
            if result.returncode:raise RuntimeError('构建失败，查看 '+str(log_path))
        log.write('host='+platform.machine()+' compiler_target='+triple+'\n')
        native=assets/'mf_root_udp'
        run([args.cc,'-std=c11','-O2','-Wall','-Wextra','-Werror','-static','-fno-strict-aliasing','-o',native,ROOT/'native/RootUdp.c'])
        header=native.read_bytes()[:64]
        if header[:6]!=b'\x7fELF\x02\x01' or struct.unpack_from('<H',header,18)[0]!=183:raise RuntimeError('后端不是ARM64小端ELF64')
        java=sorted((ROOT/'app/src/main/java').rglob('*.java'))
        run(['javac','-encoding','UTF-8','-source','8','-target','8','-classpath',android,'-d',work/'classes',*java])
        jar=work/'app-classes.jar'
        with zipfile.ZipFile(jar,'w') as archive:
            for path in sorted((work/'classes').rglob('*.class')):archive.write(path,path.relative_to(work/'classes').as_posix())
        run([tools/'d8','--min-api','26','--lib',android,'--output',work/'dex',jar])
        run([tools/'aapt2','link','-o',work/'resources.apk','--manifest',ROOT/'app/src/main/AndroidManifest.xml','-I',android,'-A',assets,'--min-sdk-version','26','--target-sdk-version','35'])
        # 无APK内JNI库；为STORED资源条目做4字节对齐，不依赖手机上不可执行的zipalign链接。
        with zipfile.ZipFile(work/'resources.apk') as source,zipfile.ZipFile(work/'aligned.apk','w') as target:
            for item in source.infolist():
                if item.compress_type==zipfile.ZIP_STORED:
                    offset=target.fp.tell()+30+len(item.filename.encode())+len(item.extra);padding=(-offset)%4
                    if padding:item.extra+=bytes([0xfe,0xca,padding,0])+bytes(padding)
                target.writestr(item,source.read(item.filename))
            target.writestr('classes.dex',(work/'dex/classes.dex').read_bytes(),compress_type=zipfile.ZIP_DEFLATED)
        key=args.keystore.expanduser().resolve() if args.keystore else work/'development.keystore'
        if args.keystore:
            if not key.is_file() or not env.get(args.ks_pass_env):parser.error('外部签名库及指定密码环境变量必须存在')
        else:
            # 只在本地生成新development私钥，与原手机成品签名不同，绝不交付到GitHub。
            env[args.ks_pass_env]='local-development-only'
            if not key.exists():run(['keytool','-genkeypair','-keystore',key,'-storepass:env',args.ks_pass_env,'-keypass:env',args.ks_pass_env,'-alias',args.alias,'-keyalg','RSA','-keysize','2048','-validity','3650','-dname','CN=Local Development,O=Offline,C=CN'])
        output=work/'dist';output.mkdir(exist_ok=True);apk=output/'minifire-udp-root-v0.15-local-build.apk'
        run([tools/'apksigner','sign','--ks',key,'--ks-key-alias',args.alias,'--ks-pass','env:'+args.ks_pass_env,'--key-pass','env:'+args.ks_pass_env,'--out',apk,work/'aligned.apk'])
        run([tools/'apksigner','verify','--verbose',apk]);run([tools/'aapt2','dump','badging',apk])
    result=dict(apk=str(apk),bytes=apk.stat().st_size,sha256=digest(apk),host=platform.machine(),compiler_target=triple,java_files=len(java),native_sha256=digest(native),
        original_apk_unchanged=True,signing='外部所有者签名' if args.keystore else '本地新development签名；不能假定覆盖安装原APK',
        scope='仅构建和签名；未安装/启动游戏或后端、未执行网络操作，不证明实际效果')
    (output/'build-result.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8',newline='\n')
    apk.with_suffix('.apk.sha256').write_text(result['sha256']+'  '+apk.name+'\n',encoding='utf-8',newline='\n')
    print(json.dumps(result,ensure_ascii=False,indent=2))
if __name__=='__main__':main()
