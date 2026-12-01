#!/usr/bin/env python3
"""
verify-ipa.py — IPA 完整性体检

检查项:
  1. 结构: 是否含注入的 dylib / Frameworks 异常目录
  2. 主二进制: Mach-O 架构、加密状态、非系统 LC_LOAD_DYLIB
  3. Info.plist: 版本、bundle id、注入工具标记键
  4. 凭据: certificate.p7b / identity.pk8 是否存在、哈希、P-256 配对验证

用法:
  python3 scripts/verify-ipa.py build/Reloc-unsigned.ipa
  python3 scripts/verify-ipa.py a.ipa --known-p7b cert.p7b --known-pk8 id.pk8
  退出码: 0=通过  1=发现严重问题  2=参数错误
"""
import sys, os, struct, hashlib, plistlib, zipfile, argparse, re

# ---------------- DER ----------------
def tlv(buf, off):
    tag = buf[off]; off += 1
    ln = buf[off]; off += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[off:off+n], 'big'); off += n
    return tag, buf[off:off+ln], off+ln

def kids(body):
    out, off = [], 0
    while off < len(body):
        t, v, off = tlv(body, off)
        out.append((t, v))
    return out

def oid(v):
    if not v: return ''
    first = v[0]
    parts = [str(first // 40), str(first % 40)]
    acc = 0
    for b in v[1:]:
        acc = (acc << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(str(acc)); acc = 0
    return '.'.join(parts)

LABELS = {'2.5.4.3':'CN','2.5.4.6':'C','2.5.4.7':'L','2.5.4.8':'ST','2.5.4.10':'O',
          '2.5.4.11':'OU','2.5.4.5':'serialNumber'}

def name_str(body):
    out = []
    for t, rdn in kids(body):
        if t != 0x31: continue
        for t2, atv in kids(rdn):
            if t2 != 0x30: continue
            it = kids(atv)
            if len(it) < 2: continue
            k = oid(it[0][1])
            try:
                v = it[1][1].decode('utf-8', 'replace')
            except Exception:
                v = it[1][1].hex()
            out.append(f"{LABELS.get(k, k)}={v}")
    return ', '.join(out)

def parse_cert(der):
    _, body, _ = tlv(der, 0)
    tbs = kids(body)[0][1]
    f = kids(tbs)
    i = 0
    if f[0][0] == 0xA0: i = 1
    i += 1  # serial
    i += 1  # sigalg
    issuer = name_str(f[i][1]); i += 1
    i += 1  # validity
    subject = name_str(f[i][1]); i += 1
    point = None
    try:
        spki = kids(f[i][1])
        bs = spki[1][1]
        raw = bs[1:] if bs and bs[0] == 0 else bs
        if len(raw) == 65 and raw[0] == 4:
            point = (int.from_bytes(raw[1:33], 'big'), int.from_bytes(raw[33:65], 'big'))
    except Exception:
        pass
    is_ca = False
    for j in range(i+1, len(f)):
        if f[j][0] == 0xA3:
            for _, w in kids(f[j][1]):
                for _, e in kids(w):
                    if e[0] != 0x30: continue
                    ef = kids(e)
                    if len(ef) >= 2 and oid(ef[0][1]) == '2.5.29.19':
                        val = ef[-1][1]
                        if val[:1] == b'\x01':
                            is_ca = val[1] != 0
    return dict(subject=subject, issuer=issuer, is_ca=is_ca, point=point)

def pkcs7_certs(der):
    _, body, _ = tlv(der, 0)
    content = None
    for t, v in kids(body):
        if t == 0xA0: content = v
    if content is None: raise ValueError('不是 PKCS#7 容器')
    sd = kids(content)[0][1]
    out = []
    for t, v in kids(sd):
        if t != 0xA0: continue
        off = 0
        while off < len(v):
            s = off
            ct, cv, off = tlv(v, off)
            if ct == 0x30: out.append(v[s:off])
    return out

def pkcs8_parse(der):
    _, body, _ = tlv(der, 0)
    f = kids(body)
    alg = kids(f[1][1])
    alg_oid = oid(alg[0][1])
    par_oid = oid(alg[1][1]) if len(alg) > 1 else None
    _, ec_body, _ = tlv(f[2][1], 0)
    d = None
    for t, v in kids(ec_body):
        if t == 0x04: d = v
    return dict(alg_oid=alg_oid, param_oid=par_oid, d=d)

# ---------------- P-256 ----------------
P  = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
A  = P - 3
GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5

def _add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    x1,y1 = p1; x2,y2 = p2
    if x1 == x2 and (y1+y2) % P == 0: return None
    if p1 == p2:
        lam = (3*x1*x1 + A) * pow(2*y1, P-2, P) % P
    else:
        lam = (y2-y1) * pow(x2-x1, P-2, P) % P
    x3 = (lam*lam - x1 - x2) % P
    return (x3, (lam*(x1-x3) - y1) % P)

def pmul(k, pt):
    r = None
    while k:
        if k & 1: r = _add(r, pt)
        pt = _add(pt, pt); k >>= 1
    return r

# ---------------- Mach-O ----------------
SYSTEM_PREFIXES = ('/usr/lib/', '/System/Library/', '@rpath/libswift', '@executable_path/Frameworks/libswift')

def macho_report(data):
    if len(data) < 32: return None
    magic = struct.unpack_from('<I', data, 0)[0]
    if magic != 0xFEEDFACF:
        return dict(magic=magic, ok=False, cryptid=None, libs=[], bad=[])
    ncmds = struct.unpack_from('<I', data, 16)[0]
    cputype = struct.unpack_from('<i', data, 4)[0]
    off, libs, cryptid = 32, [], None
    for _ in range(ncmds):
        if off + 8 > len(data): break
        cmd, sz = struct.unpack_from('<II', data, off)
        if cmd in (0xC, 0x18, 0x18 | 0x80000000, 0x1F | 0x80000000):
            no = struct.unpack_from('<I', data, off+8)[0]
            e = data.find(b'\x00', off+no)
            if e > 0: libs.append(data[off+no:e].decode('utf-8', 'replace'))
        elif cmd in (0x2C, 0x21):
            cryptid = struct.unpack_from('<I', data, off+16)[0]
        if sz <= 0: break
        off += sz
    bad = [l for l in libs if not l.startswith(SYSTEM_PREFIXES)]
    return dict(magic=magic, ok=True, cputype=cputype, cryptid=cryptid, libs=libs, bad=bad)

# ---------------- 主流程 ----------------
SUSPICIOUS_PLIST = ('IPAPatch', 'Inject', 'Patch Tool', 'substrate', 'subetrate')
BAD_DIR_PAT = re.compile(r'(InjectIPA|IPAInject|_dylibs|Frameworks/Inject)', re.I)

def self_check_creds(dirpath):
    """仅校验凭据目录：格式、曲线、私钥与叶子证书配对。"""
    p7b_p = os.path.join(dirpath, 'certificate.p7b')
    pk8_p = os.path.join(dirpath, 'identity.pk8')
    print('=' * 70)
    print(f'凭据自检: {dirpath}')
    print('=' * 70)
    if not os.path.exists(p7b_p) or not os.path.exists(pk8_p):
        print('  [!] 缺少 certificate.p7b 或 identity.pk8')
        return 1
    p7b = open(p7b_p, 'rb').read()
    pk8 = open(pk8_p, 'rb').read()
    print(f'  certificate.p7b: {len(p7b)} B  sha256={hashlib.sha256(p7b).hexdigest()}')
    print(f'  identity.pk8   : {len(pk8)} B  sha256={hashlib.sha256(pk8).hexdigest()}')
    try:
        certs = pkcs7_certs(p7b)
        for c in certs:
            ci = parse_cert(c)
            print(f'    {"[CA]" if ci["is_ca"] else "[叶子]"} {ci["subject"]}')
            print(f'          Issuer: {ci["issuer"]}')
        ki = pkcs8_parse(pk8)
        print(f'  私钥算法: {ki["alg_oid"]}  曲线: {ki["param_oid"]}')
        if ki['param_oid'] != '1.2.840.10045.3.1.7':
            print('  [!] 私钥不是 prime256v1'); return 1
        if not ki['d'] or len(ki['d']) != 32:
            print('  [!] 私钥标量长度异常'); return 1
        Q = pmul(int.from_bytes(ki['d'], 'big'), (GX, GY))
        matched = [c for c in certs if not parse_cert(c)['is_ca'] and parse_cert(c)['point'] == Q]
        if len(matched) == 1:
            print('  配对验证: 通过 (恰好 1 张叶子匹配)')
            print('结论: 凭据可用')
            print('=' * 70)
            return 0
        print(f'  [!] 配对失败: 匹配 {len(matched)} 张叶子（需恰好 1 张）')
        print('=' * 70)
        return 1
    except Exception as e:
        print(f'  [!] 解析失败: {e}')
        print('=' * 70)
        return 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('ipa', nargs='?')
    ap.add_argument('--known-p7b')
    ap.add_argument('--known-pk8')
    ap.add_argument('--self-check-creds', metavar='DIR',
                    help='只校验指定目录下的 certificate.p7b / identity.pk8')
    args = ap.parse_args()

    if args.self_check_creds:
        return self_check_creds(args.self_check_creds)

    if not args.ipa:
        print('用法: verify-ipa.py <ipa> [--known-p7b F] [--known-pk8 F]')
        print('      verify-ipa.py --self-check-creds <dir>')
        return 2

    if not os.path.exists(args.ipa):
        print(f'找不到文件: {args.ipa}'); return 2

    print('=' * 70)
    print(f'IPA: {args.ipa}')
    print(f'大小: {os.path.getsize(args.ipa):,} B')
    print('=' * 70)

    z = zipfile.ZipFile(args.ipa)
    names = z.namelist()
    fails, warns = [], []

    # 1 结构
    print(f'\n[1] 结构检查  (共 {len(names)} 条目)')
    dylibs = [n for n in names if n.endswith('.dylib')]
    bad_dirs = [n for n in names if BAD_DIR_PAT.search(n)]
    if dylibs:
        print('  [!] 发现 .dylib 文件:')
        for n in dylibs: print(f'      {n}  ({z.getinfo(n).file_size} B)')
        fails.append(f'包含 {len(dylibs)} 个 dylib')
    else:
        print('  无 .dylib ✓')
    if bad_dirs:
        print('  [!] 可疑注入目录:')
        for n in bad_dirs[:10]: print(f'      {n}')
        fails.append('存在注入目录标记')
    has_sig = any(n.endswith('_CodeSignature/CodeResources') for n in names)
    print(f'  代码签名: {"有" if has_sig else "无（未签名，属正常）"}')

    # 2 主二进制
    print('\n[2] 主二进制')
    app_dirs = sorted({n.split('/')[1] for n in names if n.startswith('Payload/') and n.count('/') >= 2})
    if not app_dirs:
        print('  [!] 找不到 Payload/*.app'); fails.append('Payload 结构异常'); z.close(); return report(fails, warns)
    app = f'Payload/{app_dirs[0]}'
    exe_candidates = [n for n in names if re.fullmatch(re.escape(app) + r'/[^/.]+', n)]
    if not exe_candidates:
        print('  [!] 找不到主二进制'); fails.append('主二进制缺失'); z.close(); return report(fails, warns)
    exe = exe_candidates[0]
    data = z.read(exe)
    print(f'  {exe}  {len(data):,} B')
    print(f'  SHA-256: {hashlib.sha256(data).hexdigest()}')
    mr = macho_report(data)
    if not mr or not mr['ok']:
        print('  [!] 不是标准 Mach-O 64'); fails.append('主二进制格式异常')
    else:
        print(f'  CPU: 0x{mr["cputype"]:X}  (16777228=arm64)')
        print(f'  加密: cryptid={mr["cryptid"]}  {"未加密 ✓" if mr["cryptid"] == 0 else "已加密 ✗"}')
        print(f'  依赖库: {len(mr["libs"])} 个')
        if mr['bad']:
            print('  [!] 非系统依赖:')
            for b in mr['bad']: print(f'      {b}')
            fails.append(f'{len(mr["bad"])} 个非系统依赖库')
        else:
            print('  全部为系统库 ✓')

    # 3 Info.plist
    print('\n[3] Info.plist')
    ipath = f'{app}/Info.plist'
    if ipath in names:
        info = plistlib.loads(z.read(ipath))
        for k in ('CFBundleIdentifier', 'CFBundleShortVersionString', 'CFBundleVersion', 'MinimumOSVersion'):
            print(f'  {k:28s}: {info.get(k)}')
        print(f'  {"UIBackgroundModes":28s}: {info.get("UIBackgroundModes")}')
        sus = [k for k in info if any(s.lower() in k.lower() for s in SUSPICIOUS_PLIST)]
        if sus:
            print(f'  [!] 可疑键: {sus}'); fails.append('Info.plist 含注入标记键')
        else:
            print('  无注入标记键 ✓')
        if 'audio' in (info.get('UIBackgroundModes') or []):
            warns.append('UIBackgroundModes 仍含 audio（代码已不用音频）')
    else:
        print('  [!] 缺失'); fails.append('Info.plist 缺失')

    # 4 凭据
    print('\n[4] MFi 凭据')
    p7b_n = next((n for n in names if n.endswith('certificate.p7b')), None)
    pk8_n = next((n for n in names if n.endswith('identity.pk8')), None)
    if not p7b_n or not pk8_n:
        print('  [!] 凭据缺失 —— App 能装不能用（会在 0xAA00 鉴权失败）')
        fails.append('缺少 MFi 凭据')
    else:
        p7b = z.read(p7b_n); pk8 = z.read(pk8_n)
        print(f'  {p7b_n}  {len(p7b)} B')
        print(f'    SHA-256: {hashlib.sha256(p7b).hexdigest()}')
        print(f'  {pk8_n}  {len(pk8)} B')
        print(f'    SHA-256: {hashlib.sha256(pk8).hexdigest()}')
        if args.known_p7b and os.path.exists(args.known_p7b):
            ok = open(args.known_p7b, 'rb').read() == p7b
            print(f'    与基准比: {"相同 ✓" if ok else "不同 ✗"}')
            if not ok: fails.append('certificate.p7b 与基准不一致')
        if args.known_pk8 and os.path.exists(args.known_pk8):
            ok = open(args.known_pk8, 'rb').read() == pk8
            print(f'    与基准比: {"相同 ✓" if ok else "不同 ✗"}')
            if not ok: fails.append('identity.pk8 与基准不一致')
        try:
            certs = pkcs7_certs(p7b)
            print(f'  证书数: {len(certs)}')
            for c in certs:
                ci = parse_cert(c)
                print(f'    {"[CA]" if ci["is_ca"] else "[叶子]"} {ci["subject"]}')
                print(f'          Issuer: {ci["issuer"]}')
            ki = pkcs8_parse(pk8)
            print(f'  私钥算法: {ki["alg_oid"]} 曲线: {ki["param_oid"]}')
            if ki["param_oid"] != '1.2.840.10045.3.1.7':
                fails.append('私钥不是 P-256')
            elif ki["d"] and len(ki["d"]) == 32:
                Q = pmul(int.from_bytes(ki["d"], 'big'), (GX, GY))
                matched = [c for c in certs if not parse_cert(c)['is_ca'] and parse_cert(c)['point'] == Q]
                print(f'  配对验证: {"✓ 恰好 1 张叶子匹配" if len(matched) == 1 else f"✗ 匹配 {len(matched)} 张"}')
                if len(matched) != 1:
                    fails.append('私钥与证书不配对')
        except Exception as e:
            print(f'  [!] 解析失败: {e}'); fails.append('凭据解析失败')

    z.close()
    return report(fails, warns)

def report(fails, warns):
    print('\n' + '=' * 70)
    if warns:
        print('警告:')
        for w in warns: print(f'  - {w}')
    if fails:
        print('结论: 未通过 ✗')
        for f in fails: print(f'  - {f}')
        print('=' * 70)
        return 1
    print('结论: 通过 ✓  可以签名安装')
    print('=' * 70)
    return 0

if __name__ == '__main__':
    sys.exit(main())
