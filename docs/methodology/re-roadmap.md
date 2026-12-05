# RE 路线图（Reverse Engineering 作为第五条打法）

来源：`Awesome-REA`（[reacher-z/Awesome-REA](https://github.com/reacher-z/Awesome-REA)）
5,588 条资源 / 4,248 个案例 / 442 篇论文，按六个域组织。我们取其中与我们目标相关的部分，落成两个技能 + 下面这张决策表。

## 一、REA 的六个域与我们的相关性

| 域 | 资源量 | 对我们的用途 | 对应技能 |
|---|---|---|---|
| **Website** | 136 | 反混淆前端、还原接口（我们已在做） | `web-recon` / `api-surface` |
| **Game** | 3,214 | 不相关（游戏私服/外挂） | — |
| **App** | 408 | **APK 反编译、抓端点、找密钥（高相关）** | `apk-reverse` |
| **Native Binary** | 546 | **.so / 固件 ELF、补丁比对（高相关）** | `native-binary-re` |
| **Firmware & Hardware** | 295 | 固件提取、UART/JTAG（设备类目标才用） | 暂缺 |
| **Protocol** | 737 | 私有协议还原（设备/客户端通信） | 暂缺 |

## 二、什么时候用哪条路（决策表）

| 手上有什么 / 卡在哪 | 走哪条 | 工具 | 典型产出 |
|---|---|---|---|
| 目标有 App 在 scope，Web 面被 attestation 挡 | **APK 静态** | jadx + apktool + `apk_analyze.py` | 真实端点、请求头、签名逻辑 |
| 签名/加密在 `.so` 里 | **Native 静态** | Ghidra / objdump / Frida | 算法还原、可复现签名 |
| 只有二进制，没有源码 | **补丁比对** | Ghidra Version Tracking | 修复了什么的函数级结论 |
| 有固件镜像 | **固件提取** | binwalk（需装） | 硬编码密钥、调试接口、私有协议 |
| 抓到了加密流量 | **协议还原** | Frida hook + Wireshark | 明文结构、可重放请求 |
| 只有 Web 面，无 App | 不走 RE | — | 回到 `authz-matrix` / `api-surface` |

## 三、我们手上三条可执行路线

### 路线 A：World App（已有 APK，最现成）

```
base.apk → jadx 反编译 → 找 OkHttp 拦截器（x-zkp-proof 生成点）
        → 找不到（Rust）→ 提取 lib/*/lib*.so → objdump -T 看 uniffi 符号
        → Ghidra 反编译 attestation 生成函数 → 还原 426 的通行条件
```
**卡点**：需要装 Ghidra（有 JDK）+ 时间；Frida 需要 root 或 patch 过的 App。

### 路线 B：FloQast（无二进制，走源码）

`orb-*` 仓库已 clone，但那是 Worldcoin 的。FloQast 只给 Web + 微服务 → **不走 RE**。

### 路线 C：任何"只有 App 有功能"的目标

例：Bykea（Web 全被地理封锁，但 App 在 scope）→ APK 逆向拿端点 → 直接打 API。
**Bykea 的 APK 我们还没试过**，这是被忽略的一条捷径。

## 四、工具清单（本机状态）

| 工具 | 状态 | 路径 |
|---|---|---|
| adb 37.0.3 | ✅ | `C:\Users\Asus\platform-tools\adb.exe` |
| jadx 1.5.7 | ✅ | `C:\Users\Asus\Tools\jadx\bin\jadx.bat` |
| apktool 3.0.3 | ✅ | `C:\Users\Asus\tools\apktool\apktool.jar` |
| frida 17.30.2 | ✅ | `py -3 -c "import frida"` |
| objdump | ✅ | mingw64 |
| Ghidra | ❌ | 装法见 `native-binary-re` 技能 |
| binwalk | ❌ | 固件阶段再装 |

## 五、纪律（RE 特有）

1. **只逆 scope 内的 App/固件**；`out_of_scope` 的包不碰
2. **动态 hook 只在授权设备**，且只用自己账号
3. **重打包后必须验证签名校验点**，否则装了也起不来
4. **key/算法必须能验证**：能过一次无害调用，或能复现出服务端接受的签名
5. **不公开未修复漏洞的 PoC**

## 六、和现有打法的关系

```
Web/API 测试（authz-matrix / api-surface）
        │  被 attestation / 证书固定 / 私有签名挡住
        ▼
RE（apk-reverse → native-binary-re）
        │  拿到真实头/签名/端点
        ▼
回到 Web/API 测试（带着合法请求）
```
**RE 不是替代品，是"破门工具"**——它把"进不去的登录态"变成"能构造的合法请求"。
