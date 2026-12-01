# Reloc 1.0.7 打包指南

> 原作者已停止更新并删除安装包。本文档说明如何从源码自行构建。
> 当前版本：**1.0.7 (Build 8)**，最低系统 iOS 16.0。

---

## 0. 先读：三个硬约束

| 约束 | 说明 | 能否绕过 |
| :--- | :--- | :--- |
| **必须 macOS** | iOS 编译链（xcodebuild / actool / codesign / swiftc ios target）仅 macOS 提供 | 否。可用 GitHub Actions 的 macOS Runner 替代本地 Mac |
| **MFi-v3 凭据不在仓库** | `.gitignore` 排除 `*.p7b` / `*.pk8`，`Reloc/Resources/MFi/` 只有 `.gitkeep` | 否。必须自行取得，否则 App 能装不能用 |
| **iOS 16+ 侧载需开发者模式** | 自签 IPA 安装后须开「设置 → 隐私与安全性 → 开发者模式」并重启 | 否（企业证书 / TestFlight 除外） |

### 关于 MFi 凭据的影响

```
缺少凭据时的运行表现：
  虚拟外设创建   ✅ 成功
  iAP2 链路握手  ✅ 成功
  0x1D00/0x1D01  ✅ 身份声明通过
  0xAA00 → 0xAA01 发送证书容器  ✅
  0xAA02 挑战 → 0xAA03 签名     ❌ 无法签名
  0xAA04 AuthenticationFailed   ❌ 判定致命错误，不重试
  → locationd 不采纳坐标，定位注入失败
```

需要两个文件，放在 `Reloc/Resources/MFi/`：

- `certificate.p7b` —— DER 编码的 PKCS#7 证书容器
- `identity.pk8` —— 未加密的 DER PKCS#8 P-256 私钥，须与证书里唯一非 CA 叶子证书匹配

`RLMFiSigner` 会校验：证书容器可解析、私钥可解析、私钥公钥与叶子证书公钥一致、叶子非 CA。任一不符直接初始化失败。

### 编译 vs 运行：凭据到底影响哪一步

| 环节 | 需要凭据 | 说明 |
| :--- | :---: | :--- |
| `xcodebuild` 编译 | ❌ | 凭据只是被拷进 App 包的资源，不参与编译 |
| 生成 IPA | ❌ | 同上 |
| App 启动、界面 | ❌ | 能正常打开 |
| iAP2 握手 `SYN/ACK` | ❌ | 与凭据无关 |
| 身份声明 `0x1D00/0x1D01` | ❌ | 与凭据无关 |
| **MFi 鉴权 `0xAA00~0xAA05`** | **✅** | 缺凭据 → `0xAA04` |
| **定位真正注入** | **✅** | 鉴权不过，`locationd` 不采纳 |

**结论：没有凭据也能打包成功，但产出的 IPA 装上去只能看界面，定位不会生效。**

### 凭据如何进入构建产物（不上传仓库）

凭据不进 git 历史，而是通过 GitHub Actions Secrets 在构建时注入：

```
本地 Reloc/Resources/MFi/certificate.p7b
  → base64 → 仓库 Secret: MFI_CERT_P7B_BASE64
  → workflow 中 base64 -d 还原到 Reloc/Resources/MFi/
  → xcodegen 以 type: folder 打包进 Bundle
  → IPA 内 Payload/Reloc.app/MFi/certificate.p7b ✅
```

所以「最终 IPA 里一定有凭据」与「仓库里从来没有凭据」两件事同时成立。

未配置 Secrets 时：workflow 会在 Inject 步骤打 `::warning::`，构建照常完成，IPA 照常上传，但最后的 **Verify package integrity** 步骤会以「缺少 MFi 凭据」判失败——这是刻意设计的门禁，避免把不可用的产物当成成品。

---

## 1. 路线选择

### 路线 A：本地 Mac（推荐，最快）

要求：macOS 14+，**Xcode 16+**。

> 必须 Xcode 16 及以上：源码在 `#available(iOS 18.2, *)` 分支里用了 `OpenURLIntent`（iOS 18 SDK），
> 用 Xcode 15 会在 `RelocAppIntents.swift` 报 `cannot find 'OpenURLIntent' in scope`。
> 官方 1.0.7 的包是用 Xcode 27.1 / iOS 27.1 SDK 构建的（`DTSDKName: iphoneos27.1`）。

```bash
# 1. 安装 XcodeGen
brew install xcodegen

# 2. 放好 MFi 凭据（若无则跳过，但产物不可用）
mkdir -p Reloc/Resources/MFi
cp /path/to/certificate.p7b Reloc/Resources/MFi/
cp /path/to/identity.pk8   Reloc/Resources/MFi/

# 3. 一键构建
chmod +x scripts/build-ipa.sh
./scripts/build-ipa.sh --clean

# 产物: build/Reloc.ipa（未签名）
```

需要已签名可安装的 IPA：

```bash
TEAM_ID=你的10位团队ID ./scripts/build-ipa.sh --sign
```

### 路线 B：GitHub Actions（Windows 用户首选）

已提供 [`.github/workflows/build-ipa.yml`](../.github/workflows/build-ipa.yml)。

```bash
# 在仓库根目录
git init
git add .
git commit -m "build 1.0.7"
git branch -M main
git remote add origin https://github.com/<你>/Reloc.git
git push -u origin main
```

然后到 GitHub 仓库 → **Actions** → **Build Unsigned IPA** → **Run workflow**。

产物在 workflow 运行结束后，页面底部 **Artifacts → Reloc-unsigned-ipa** 下载。

**配置 MFi 凭据（可选）**：仓库 → Settings → Secrets and variables → Actions → New repository secret

| Secret 名称 | 内容 |
| :--- | :--- |
| `MFI_CERT_P7B_BASE64` | `base64 -i certificate.p7b \| pbcopy` 的结果 |
| `MFI_IDENTITY_PK8_BASE64` | `base64 -i identity.pk8 \| pbcopy` 的结果 |

在 Windows 上生成 base64：

```powershell
[Convert]::ToBase64String([IO.File]::ReadAllBytes("certificate.p7b"))
[Convert]::ToBase64String([IO.File]::ReadAllBytes("identity.pk8"))
```

> 注意：私有仓库 macOS Runner 按 10 倍计费，一次约 5-8 分钟 = 50-80 分钟额度。公开仓库免费无限。
> 把含 MFi 凭据的仓库设为公开 = 凭据泄露。**凭据务必只走 Secrets，不要把文件提交进仓库。**

### 路线 B2：Codemagic（GitHub macOS runner 拿不到时用这个）

实测：GitHub Free 账号（`plan: None`）提交 `runs-on: macos-15` / `macos-14` 的任务会出现
`runner_name` 为空、`steps: 0`、排队 15 分钟后被取消——即**账号没有 macOS runner 资格**，
而同一账号的 `ubuntu-latest` 正常执行。此时改用 Codemagic（免费 500 分钟/月，含 macOS）：

1. 打开 https://codemagic.io/ 用 GitHub 登录
2. **Add application** → 选 `DemonRR/Reloc` → 框架选 **Other / iOS**
3. 它会自动读取仓库根目录的 `codemagic.yaml`（已随仓库提供）
4. **Environment variables** 里加两条（务必勾 **Secure**）：
   - `MFI_CERT_P7B_BASE64`
   - `MFI_IDENTITY_PK8_BASE64`
   值与 GitHub Secrets 完全相同，取自 `F:\VibeCoding\_mfi_secrets\`
5. **Start new build** → 选 `reloc-ios` 工作流
6. 构建完成在 Artifacts 下载 `Reloc-unsigned.ipa`

`codemagic.yaml` 里 `instance_type: mac_mini_m2` 如果免费额度不支持，改成默认（删掉该行）即可。

### 路线 C：云 Mac 租用

| 服务 | 价格 | 特点 |
| :--- | :--- | :--- |
| MacStadium | 约 $60/月起 | 完整 Mac，远程桌面 |
| MacinCloud | 约 $1/小时 | 按小时计费，适合一次性构建 |
| AWS EC2 mac1.metal | 按小时（较贵） | 24 小时起租 |

装好 Xcode 后按路线 A 操作。

---

## 2. 手动构建命令（不用脚本）

```bash
# 生成工程
xcodegen generate

# 未签名构建
xcodebuild build \
  -project Reloc.xcodeproj \
  -scheme Reloc \
  -configuration Release \
  -sdk iphoneos \
  -destination 'generic/platform=iOS' \
  -derivedDataPath build/DerivedData \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY=""

# 打包
rm -rf build/Payload && mkdir -p build/Payload
ditto build/DerivedData/Build/Products/Release-iphoneos/Reloc.app build/Payload/Reloc.app
(cd build && zip -qry Reloc.ipa Payload)
```

---

## 3. 安装到 iPhone

### 方式 1：Sideloadly（Windows 可用，推荐）

1. 下载 [Sideloadly](https://sideloadly.io/)（Windows / macOS）
2. 用数据线连接 iPhone，信任此电脑
3. 把 `build/Reloc.ipa` 拖入 Sideloadly
4. 输入 Apple ID（免费账号即可）
5. 点 Start，输入 Apple ID 密码 + 二次验证码
6. 安装完成后到 iPhone：**设置 → 通用 → VPN与设备管理 → 信任你的证书**
7. **设置 → 隐私与安全性 → 开发者模式 → 打开 → 重启**

限制：免费 Apple ID 签名 **7 天过期**，到期需重签。同时最多 3 个自签 App。

### 方式 2：AltStore / SideStore

自动 7 天续签，需要在电脑或同一 Wi-Fi 下装 AltServer。适合长期使用。

### 方式 3：TrollStore（仅特定系统版本）

iOS 14.0-16.6.1 / 17.0 部分版本可永久签名，无 7 天限制。先查你的系统版本是否在支持列表。

### 方式 4：企业证书签名

有企业证书的话，用 `zsign` / `ldid` 重签后可直接安装，无需开发者模式，不受 7 天限制。

```bash
# 示例：用 zsign 重签（需自行准备 p12 + mobileprovision）
zsign -k cert.p12 -p password -m app.mobileprovision -o Reloc-signed.ipa Reloc.ipa
```

### 方式 5：Xcode 直连安装（有 Mac 时最省事）

Xcode 打开 `Reloc.xcodeproj` → 选中 Reloc target → Signing & Capabilities → 选自己的 Team → 连真机 → Run。

---

## 4. 常见构建问题

| 现象 | 原因 | 解决 |
| :--- | :--- | :--- |
| `xcodegen: command not found` | 未安装 | `brew install xcodegen` |
| `error: Signing for "Reloc" requires a development team` | 未禁用签名 | 加 `CODE_SIGNING_ALLOWED=NO` |
| `No such module 'MapKit'` / `cannot find 'OpenURLIntent' in scope` | Xcode 版本过低 | 升到 **Xcode 16+** |
| `CoreAccessories.framework` 找不到 | **正常** | 该框架是私有框架，代码用 `dlopen` 运行时加载，编译期不链接 |
| 构建成功但装上闪退 | 架构不匹配 | 确认 `lipo -info` 输出包含 `arm64` |
| 装上了但定位不生效 | 缺 MFi 凭据 | 看 App 内「协议日志」是否停在 `0xAA04` |
| `UIBackgroundModes` 警告 | 遗留配置 | 无害，可忽略（或按优化建议删除 `audio`） |

---

## 5. 构建产物校验

```bash
# 版本
/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" Payload/Reloc.app/Info.plist   # 1.0.7
/usr/libexec/PlistBuddy -c "Print :CFBundleVersion"           Payload/Reloc.app/Info.plist   # 8

# 架构（应为 arm64）
lipo -info Payload/Reloc.app/Reloc

# MFi 凭据是否打进包
ls -l Payload/Reloc.app/MFi/

# 签名状态（未签名应报 code object is not signed at all）
codesign -dv Payload/Reloc.app
```

---

## 6. 修改版本号 / Bundle ID

全部在 `project.yml`：

```yaml
targets:
  Reloc:
    info:
      properties:
        CFBundleDisplayName: Reloc              # 桌面显示名
        CFBundleShortVersionString: "1.0.7"     # 版本号
        CFBundleVersion: "8"                    # 构建号
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: dev.reloc.ios  # Bundle ID
```

改完重新 `xcodegen generate`。

> 若要与原作者版本共存，把 `PRODUCT_BUNDLE_IDENTIFIER` 改成别的（如 `com.you.reloc`），并在 `CFBundleURLTypes` 里把 `reloc` scheme 一并改掉，否则两个 App 会抢同一个 URL scheme。

---

## 7. 安全提示

- 不要把 MFi 凭据提交进 Git，`.gitignore` 已排除，别用 `git add -f`
- 构建产物 `build/` 已在 `.gitignore` 中
- 自签 IPA 不要分发给他人：你的 Apple ID 会因违规被连坐封禁
- 该项目使用私有框架 `CoreAccessories`，无法上架 App Store，只能自签侧载
