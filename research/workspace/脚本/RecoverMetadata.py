#!/usr/bin/env python3
"""为标准 Il2CppDumper 生成离线 metadata 副本，不修改输入文件。
样本采用周期性区域 XOR 0x66：首个 0x1000 字节，以及每个
0x10000 周期内 [0x1000,0x5000)。首段 [0x1000,0x5000) 另有
高熵变换，当前不猜测还原；临时关闭字符串字面量表以导出类型 SDK。
"""
from pathlib import Path
import struct, json, hashlib
ROOT = Path(__file__).resolve().parents[1]
original = (ROOT / 'global-metadata.dat').read_bytes()
data = bytearray(original)
xor = bytes(x ^ 0x66 for x in range(256))
changes = []
ranges = [(0, 0x1000)] + [(base + 0x1000, min(base + 0x5000, len(data)))
                                for base in range(0, len(data), 0x10000)
                                if base + 0x1000 < len(data)]
for off, end in ranges:
    data[off:end] = original[off:end].translate(xor)
    changes.append(dict(offset=hex(off), size=end-off))
struct.pack_into('<II', data, 0, 0xFAB11BAF, 27)
# 首段高熵数据只影响 2048 条字符串字面量索引；不伪造该区内容。
struct.pack_into('<I', data, 0x0c, 0)
# 直接相关的结构校验：所有 image 的类型及 attribute 范围都必须合法。
image_off, image_size = struct.unpack_from('<II', data, 0xa8)
images = [struct.unpack_from('<10I', data, image_off+i*40)
          for i in range(image_size//40)]
for image in images:
    assert image[1] < len(images), image
    assert image[2] + image[3] <= 21747, image
    assert image[8] + image[9] <= 969276//12, image
assert sum(x[3] for x in images) == 21747
out = ROOT / '中间文件' / 'global-metadata.recovered.dat'
out.write_bytes(data)
report = dict(input_sha256=hashlib.sha256(original).hexdigest(),
              output_sha256=hashlib.sha256(data).hexdigest(),
              metadata_version=27, xor=0x66, restored_sections=changes,
              type_count=1913736//88, method_count=5932672//32,
              field_count=1274748//12, image_count=4560//40)
(ROOT / '日志' / 'MetadataRecovery.json').write_text(json.dumps(report, indent=2))
print(json.dumps(report, indent=2))
for off in [0x1ae388,0xfb0c0c,0x1183f94]:
    print(hex(off), data[off:off+96].hex(' '))
config_path = ROOT / '工具' / 'Il2CppDumper' / 'config.json'
config = json.loads(config_path.read_text(encoding='utf-8-sig'))
config['RequireAnyKey'] = False
config_path.write_text(json.dumps(config, indent=2))