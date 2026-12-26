# ADAM 研究进展：A19 / iOS 27.0 上的「借权 Root」链路

**副标题：** 在 iPhone Air 上，不依赖 SPTM 绕过，实现 Terminus KRW → 沙盒扩展逃逸 → RemoteCall 劫持无沙盒 root 守护进程

- **日期：** 2026 年 12 月 26 日
- **测试设备：** iPhone Air（`iPhone18,4`），A19 Pro（`T8150`），arm64e
- **系统版本：** iOS 27.0（`24A437`），Darwin 27.0.0（`xnu-13432.2.10~2/RELEASE_ARM64_T8150`）
- **当前状态：** 阶段性研究链路。**不是**完整越狱，**不是**发布版，**尚未**实现可用的 rootless bootstrap 与 Sileo。
- **语言：** [English](PROGRESS_A19_IOS27.md) · **简体中文**

---

## 1. 核心结论（TL;DR）

ADAM 目前在一台真机 iPhone Air（iOS 27.0，`24A437`）上打通了以下链路：

1. **内核读写（KRW）**：将 Terminus 的 ANE 漏洞利用移植到精确的 `iPhone18,4` / `24A437` kernelcache 与内存布局。
2. **文件面沙盒逃逸**：为 `/` 和 `/private/var` 签发并消费沙盒文件扩展（sandbox extension）令牌，按 boot 缓存。
3. **借权 Root 执行**：因为直接修改进程凭证会触发 SPTM 只读保护 fault，ADAM 改用用户态 RemoteCall 劫持 **`dtdeviceinfod`**（一个正在运行、`uid=0` 且**无沙盒**，`label->sandbox == 0xffffffffffffffff` 的守护进程）内部的一条线程。
4. 在 `dtdeviceinfod` 内执行任意 libc 调用，并用 `posix_spawn` **以 root 身份启动 Apple 平台二进制**（已用 `/sbin/mount` 实测写出 `uid=0` 的输出文件），完成后**干净恢复被劫持线程**（`remote getpid passed=1`）。
5. 自定义（非 Apple 信任）Mach-O 二进制仍被 **AMFI** 拦截：无论是带内嵌描述文件的 Ad Hoc 分发签名二进制，还是 ad-hoc + `get-task-allow=true` 的二进制，`posix_spawn` 均返回 `EPERM (1)`；向平台二进制注入 `DYLD_INSERT_LIBRARIES` 也在 dyld 加载阶段失败。

**这意味着什么：** 在 A19 Pro、SPTM 完好且**没有 SPTM bypass** 的前提下，我们已经拥有了一条可复现的桥梁，从 App 级内核读写原语走到**以 root 子进程执行 Apple 平台工具**。但我们还没有跨过「运行任意第三方二进制」这道墙，也还没有装上真正可用的 rootless bootstrap + Sileo。

**公开环境背景（截至 2026 年 12 月 26 日）：** iOS 27 全机型没有任何公开完整越狱，A18/A19 任何系统版本也没有任何公开越狱。Terminus 作者本人公开表示 Terminus 只是 KRW 原语，且他们没有 SPTM bypass。因此我们认为，本文记录的「借 root 守护进程 + 平台二进制 spawn」阶段对社区是有价值的具体数据点——同时我们不声称私有研究团队一定没有更进一步的内部进展。

---

## 2. 致谢与已有工作

ADAM 建立在公开成果之上，具体来源如下：

- **Terminus 内核漏洞（ANE KRW 原语）：** The Revealer Project，公开署名 `@0xjohnny`，协助者 `@forcequitOS`、`@htrowii`、`@weezerOSINT`。Terminus 公开宣称的测试范围覆盖 iPhone 11 到 iPhone Duo 的 iOS 27.0–27.2.1，但其公开偏移表**不包含** `iPhone18,4` 的 `24A437`。该漏洞已在 iOS 27.3 修复。
- **RemoteCall 用户态线程劫持：** 基于 Terminus 演示谱系中的 RemoteCall 机制（异常端口线程控制 + 远程函数调用），由 ADAM 扩展到任意非 SpringBoard 守护进程目标并实现非破坏性线程恢复。
- **Patchfinder（`kpf`）与沙盒令牌签发：** 来自 FilzaJailed27 / FilzaSlop 系列代码库，用于在设备上定位 `allproc`、`proc`/`ucred`/`label` 布局偏移并签发文件沙盒扩展。
- **Apple 平台安全参考：** Apple Platform Security 关于 SPTM/TXM 的官方文档，以及 XNU 开源头文件（`EXTERNAL_HEADERS/CoreTrust/CTEvaluate.h`、`bsd/kern/kern_codesigning.c`）。

本文中属于 ADAM 自身贡献的部分是：**`24A437` / `iPhone18,4` 适配移植**、**SPTM 数据写入排除矩阵**、**将 RemoteCall 泛化到无沙盒 root 守护进程（`dtdeviceinfod`）**、**带线程恢复的借权文件与 `posix_spawn` 执行链**，以及 **`24A437` AMFI 策略逆向分析**。

---

## 3. 全链路结构图

```
┌─────────────────────────────────────────────────────────────────────┐
│ ADAM App（mobile, uid=501，有沙盒，开发者签名 bundle）              │
└───────────────┬─────────────────────────────────────────────────────┘
                │ 1. Terminus ANE KRW（移植至 iPhone18,4 / 24A437）
                ▼
┌─────────────────────────────────────────────────────────────────────┐
│ 内核读写（经 ANE 写载体访问内核虚拟/物理内存）                      │
│   - KASLR 泄露（系统稳定后约 1.2 秒）                               │
│   - Bulk 读写会话 + 精确 H18 偏移                                   │
└───────────────┬─────────────────────────────────────────────────────┘
                │ 2. kpf 偏移 + sandbox_extension_issue_file
                ▼
┌─────────────────────────────────────────────────────────────────────┐
│ ADAM 消费沙盒文件扩展                                               │
│   - "/" 读写、"/private/var" 读写（缓存于 .sbx_tokens.plist）        │
│   - 可读根文件系统、读写 /private/var                               │
│   - 但自身沙盒内仍无法 posix_spawn（process-exec 仍拒绝）           │
└───────────────┬─────────────────────────────────────────────────────┘
                │ 3. RemoteCall（AST 注入 + 线程异常端口劫持）
                ▼
┌─────────────────────────────────────────────────────────────────────┐
│ 目标：dtdeviceinfod（uid=0, euid=0，沙盒槽位 = -1 / 无沙盒）        │
│   - 远程 libc：getuid、malloc、memset、open、write、chown……          │
│   - 远程 posix_spawn("/sbin/mount") -> rc=0，uid=0 子进程写文件      │
│   - 远程 posix_spawn(自签 jbtool)     -> rc=1 EPERM（AMFI 拦截）     │
│   - 原线程状态完整恢复（remote getpid passed=1）                     │
└─────────────────────────────────────────────────────────────────────┘
```

---

## 4. 第一阶段 — 将 Terminus KRW 移植到 `iPhone18,4` / `24A437`

### 4.1 精确构建版本解析

原版 Terminus 的 profile 表没有附带 `iPhone18,4` 在 `24A437` 上的精确偏移。我们在 `demo/app/remotecall/offsets_24a94425.h` 中新增了专用目标枚举 `KRWDuoRemoteCallTarget24A437H18`，偏移从精确 `24A437` kernelcache 的 ADRP/LDR 交叉引用中解析，并与相邻的 `24A94425` / `24B156` 指令位置交叉核对。

部分精确偏移（除注明外均为未加 slide 的内核虚拟地址）：

| 项目 | `24A437`（`iPhone18,4`）数值 | 备注 |
| --- | --- | --- |
| `allproc` | `0xfffffe000b7f8840` | 从 `24A437` 指令现场解析 |
| `pid_hash_descriptor` | `0xfffffe000b8af618` | 精确 build 全局量 |
| `platform_task_policy` | `0xfffffe0007ea5600` | 精确 build 全局量 |
| `task_shared_region_slide` | `0x644` | `task+0x644`（H18 布局；部分邻近机型为 `0x640`） |
| `thread_task_threads` | `0x410` | H18 线程布局 |
| `thread_t_tro` | `0x420` | 线程只读区指针 |
| `thread_control_port` | `0x458` | — |
| `thread_ast` | `0x43c` | AST 注入字段 |
| `thread_size` | `0x5e0` | 逻辑线程大小 |
| `thread_zone_element_size` | `0x7e0` | Zone 元素步长 |
| `thread_mach_exc_type` | `0x3c4` | Mach 异常状态 |
| `thread_mach_exc_code` | `0x3c8` | — |

`kpf`（`sources/kpf/kpf.c`）在运行时推导出的进程凭证/沙盒布局偏移：

| 项目 | 偏移 |
| --- | --- |
| `proc -> proc_ro` | `0x18` |
| `proc_ro -> ucred` | `0x30` |
| `ucred -> cr_label` | `0x78` |
| `label -> sandbox` | `0x10` |

### 4.2 稳定性与工程经验（复现必读）

- **每次 boot 只跑干净的一次 KRW 最可靠。** 同一 boot 内 `krw_deinit` 后再次 `krw_init` 会严重退化（ANE 写载体卡在 `write64_max` 或 `THROTTLE pending=4` 不动）。新一轮测试前先重启手机。
- **开机后需要静置时间。** 刚解锁立刻跑 KASLR 时序泄露，容易受开机高负载干扰失败；`unlockedSinceBoot=true` 后等约 45–60 秒，KASLR 稳定 ~1.2 秒完成。
- **微信会干扰 bulk 读写通道。** 微信后台定期触发 `host_statistics64`，抢占 bulk 缓存槽。跑探针前先杀掉微信进程，成功率显著提高。
- **签发沙盒 token 后不要 deinit KRW。** 之前 `EnsureSandboxTokens()` 首次签发后会调用 `krw_deinit()`，紧接着 `EnsureKRW()` 会导致 RemoteCall worker connect 报 `exact Duo KRW is not ready`。去掉该 `krw_deinit()` 并保证 connect 前显式调用 `EnsureKRW()` 后修复（`krw_init` 在 `ready == YES` 时幂等直接返回）。
- 原始 `24A437` kernelcache 以 gzip 压缩内置（约 24 MB），首启解压到 `Caches/Kernelcaches/kernelcache.iphone18,4-24a437.im4p` 供 `kpf` 使用。

---

## 5. 第二阶段 — 沙盒逃逸与进程普查

利用内核读原语和 `kpf` 偏移：

- 通过 `sandbox_extension_issue_file` 为 `"/"` 和 `"/private/var"` 签发读写扩展（`com.apple.app-sandbox.read-write`）并在 ADAM 内消费。
- 按 boot 将签发的 token 缓存在 `Documents/.sbx_tokens.plist`（纯文件探针命中缓存时可完全跳过 KRW 初始化）。
- 已验证效果：
  - 全盘根文件系统读取权限，`/private/var` 下读写权限。
  - 当 root 将 `/private/var/jb` 属主 `chown` 给 `501:501` 后，ADAM 自己（uid 501）就能直接往 `/private/var/jb` 写文件并设 `0755`，不再需要 root 帮忙写文件。

### 沙盒逃逸做不到的事

1. **ADAM 自身沙盒内仍没有 `process-exec`。** 在 ADAM 内 `posix_spawn` 任何工具全部 `rc=1 (EPERM)`，包括 `/sbin/mount`、`/usr/libexec` 工具，乃至我们自己 `.app` bundle 内的 `jbtool-dev`（消费沙盒扩展前后都不行）。
2. **`com.apple.sandbox.executable` 类令牌请求被拒。** 用该类字符串调用 `sandbox_extension_issue_file` 返回失败 `errno=1 (EPERM)`。`com.apple.app-sandbox.read-write` 能签发并允许文件 I/O，但不解除可执行代码策略。
3. **App bundle 根目录里的散装二进制装上手机后 mode 是 `0644`。** 直接放在 `Demo.app` 根目录（不符合 Xcode/installer 视为代码文件的目录约定）的 helper 会以资源形式安装为 `0644`。这就是为什么早期从 bundle 根路径 spawn 报过 `EACCES (13)` 而非 AMFI 的 `EPERM (1)`。下文所有干净的 AMFI 测试都使用预先铺到 `/private/var/jb` 且 `stat` 确认 **`0755`** 的文件。

### 进程普查的关键发现：`sandbox == 0xffffffffffffffff` 代表「无沙盒」

早期 census 脚本把「无沙盒」当成 `label->sandbox == 0` 来筛，结果筛出 `noSandbox=0`。把 `launchd`（pid 1）和 `dtdeviceinfod` 的值打出来对比后发现：**24A437 上无沙盒进程的 `label+0x10` 存的是 `0xffffffffffffffff`（`-1` 哨兵值）**。全机约 500 个进程普查确认：

- `dtdeviceinfod`：`uid=0`，`label->sandbox = 0xffffffffffffffff` → **root 且完全无沙盒**。
- `launchd`（pid 1）：`uid=0`，同样的哨兵值。

这让 `dtdeviceinfod` 成为理想的 RemoteCall 宿主：拥有 root 凭证，同时**没有额外沙盒 profile** 去限制 `posix_spawn` 或文件路径。

---

## 6. 第三阶段 — 已排除路线（实测否定结论）

在选定借权执行之前，我们实测了经典的纯数据面提权与 AMFI 绕过手段。在 A19 Pro / iOS 27.0 上它们全部被 SPTM 或 AMFI 封死：

| 尝试 | 方法 | 实测结果 | 结论 |
| --- | --- | --- | --- |
| 直接改 `uid` | 用 ANE 载体把 `ucred + 0x18` 写 `0` | 内核 permission fault（PC 在 ANE 写载体路径） | `ucred` 页对内核写只读（SPTM 保护） |
| 换 `ucred` 指针 | 写 `proc_ro + 0x30` 指向 launchd 的 `ucred`（`--jb-cred-swap`） | permission fault | `proc_ro` 受 SPTM 只读保护 |
| 清零沙盒 label | 把 `label + 0x10` 写 `0`（`--jb-label-apply`） | permission fault level 3（已先确认 self label 独占） | `label` 受 SPTM 只读保护 |
| AMFI trustcache 链表注入 | 逆向 + Dopamine 等公开越狱资料核对 | 链表根（`ppl_trust_cache_rt` / `txm_trustcache_root`）位于 SPTM 保护内存 | 没有 SPTM bypass，内核 KRW 无法往 trustcache 插 CDHash |
| App 内 `posix_spawn` | 测系统工具 + dev/adhoc/raw 签名 helper | 全部 `rc=1 (EPERM)` | App 沙盒 `process-exec` 拒绝非主二进制 |
| RemoteCall 注入 `launchd`（pid 1） | `--rc-target-name launchd --rc-thread-index 1` | 设备掉出 USB 并重启（watchdog / pid 1 失稳） | **不要劫持 launchd 线程。** 用 `dtdeviceinfod` 这类非关键守护进程 |

Apple 官方安全文档解释了原因：SPTM 与 TXM 运行在比 XNU 内核更高的特权级，即便攻击者拥有任意内核内存读写并绕过控制流保护，页表与信任相关数据结构依然受到保护。

---

## 7. 第四阶段 — 在 `dtdeviceinfod` 中通过 RemoteCall 借权 Root

### 7.1 机制

我们把 RemoteCall 从 `SpringBoard` 扩展到任意进程名和线程索引（`--rc-target-name`、`--rc-thread-index`、`--rc-root-ops`）：

1. 从 `allproc` 按名字找到目标 `proc`（`dtdeviceinfod`），选目标线程索引（实测**线程索引 1** 稳定；线程 0 经常不进异常）。
2. 在目标线程的异常 action 上挂接我们的异常端口并注入 AST 触发陷入（`INJECT ast=...`）。
3. `dtdeviceinfod` 线程常处于空闲休眠——注入 AST 后，外部每秒执行一次轻量 `xcrun devicectl device info processes` 查询，能可靠促使守护进程处理工作并触发我们的异常（在 60 秒首异常窗口内）。
4. 线程陷入我们的异常处理器后，通过布置用户态线程状态（寄存器 + 栈）跳到目标 libc 函数地址执行，返回时再触发异常交还控制权。
5. 大于 80 字节的数据块（路径字符串、`argv`/`envp` 指针数组等）先远程 `malloc(0x4000)`，再通过 **`RCDuoWriteTargetBuffer`** 写入：反复调用远程 `setjmp`，利用参数溢出到目标栈帧 callee-saved 寄存器区的副作用分块落数据，无需额外的目标任意写原语。
6. 恢复精确的原始异常线程状态并回复异常，先校验状态恢复（`RESTORE verified=1`），再额外执行一次干净的远程 `getpid` 证明线程存活且正常执行（`remote getpid passed=1`）。

### 7.2 已验证的目标内 libc 执行

干净重启后运行 `--jb-remote-probe --rc-target-name dtdeviceinfod --rc-thread-index 1 --rc-root-ops`：

```text
RC DUO ROOT uid=0 euid=0
RC DUO ROOT chown=0
RC DUO ROOT OPS DONE buffer=0x7692c90000 mkdir=-1 chown=0 fd=3 write=8
...
check /private/var/jb: exists mode=0755 uid=501
check /private/var/jb/.rootok: exists mode=0540 uid=0 size=8
content .rootok >>>
root-ok
```

说明：
- 后续轮次 `mkdir("/private/var/jb", 0755)` 返回 `-1` 是因为目录已存在（`EEXIST`）。
- `/private/var/jb/.rootok` 属主为 **`uid=0`**，内容（`root-ok`）**跨手机重启持久保留**（`/private/var` 文件系统本身是持久的；不持久的是我们内存里的权限）。
- `/private/var/jb` 属主已改为 `501:501`（`mobile:mobile`），ADAM 可以直接预铺二进制和 dylib 进去。

### 7.3 `dtdeviceinfod` 内的 `posix_spawn` 测试矩阵（核心结果）

`posix_spawn` 直接返回 errno 数值本身（而不是设置全局 `errno`），以下均为目标函数真实返回值加落盘副作用：

| 目标与签名方式 | 磁盘权限 | `posix_spawn` 返回值 | 副作用 / 结果 |
| --- | --- | --- | --- |
| **`/sbin/mount`**（Apple 平台二进制） | 系统 `0755` | **`0`（`rc=0`）** | **成功。** 通过 `posix_spawn_file_actions_addopen` 将 stdout+stderr 重定向到 `/private/var/jb/mount.txt`（`uid=0`、`0644`、约 960 字节）。 |
| `/usr/sbin/netstat`（平台二进制）+ `DYLD_INSERT_LIBRARIES=/private/var/jb/libjbtool.dylib` | 系统 `0755` + dylib `0755`（`uid=501`，带 profile 的 Ad Hoc 签名） | spawn 本身返回 `0` | root 创建了 `dylib.txt`（`uid=0`、**`0` 字节**）；dylib 构造函数标记 `.jbtool_dylib` **未写出**。子进程启动后在 dyld 库校验阶段死亡。 |
| `/private/var/jb/jbtool` — **Ad Hoc 分发证书**（`iPhone Distribution`）+ 匹配的内嵌 `embedded.mobileprovision`（含本机 UDID、`application-identifier`、team ID） | **`0755`**（同轮 `stat` 确认） | **`1`（`EPERM`）** | 未执行。 |
| `/private/var/jb/jbtool-gta` — **裸 ad-hoc 签名（`codesign -s -`）+ `get-task-allow=true` entitlement** | **`0755`**（同轮 `stat` 确认） | **`1`（`EPERM`）** | 未执行。裸 ad-hoc 没有 CoreTrust 证书策略位，也没有 profile；单靠 `get-task-allow` 不够。 |
| `Demo.app` bundle 根目录的 `jbtool-dev` | 手机上为 `0644`（安装器资源权限） | `13`（`EACCES`） | 因缺执行位，对 AMFI 而言结论不充分；干净结论以上面 `0755` 的 `/private/var/jb/jbtool` 为准。 |

两轮完整批量测试末尾目标线程均恢复成功（`remote getpid passed=1`），设备保持正常运行。由于恢复了被劫持线程上下文，`dtdeviceinfod` 后续照常工作。

### 7.4 挂载表证据（由 root `/sbin/mount` 抓取）

```
com.apple.os.update-...@/dev/disk2s1 on / (apfs, sealed, local, nosuid, read-only, journaled)
devfs on /dev (devfs, local, nosuid, nobrowse)
/dev/disk2s6 on /private/preboot (apfs, local, nosuid, journaled, noatime, nobrowse)
/dev/disk2s3 on /private/xarts (apfs, local, nodev, nosuid, journaled, noatime, nobrowse)
/dev/disk2s2 on /private/var (apfs, local, nodev, nosuid, journaled, noatime, protect)
...
/dev/disk5s1 on /System/Developer (apfs, sealed, local, nosuid, read-only, journaled, noatime, nobrowse)
```

关键结论：
- **`/private/var` 和 `/private/preboot` 都没有挂 `noexec`。** 自签二进制的 `EPERM` **不是** `noexec` 挂载标志或 POSIX 权限问题，而是 AMFI 代码签名策略。
- 根卷 `/` 是 sealed 只读（`sealed, read-only`），因此持久化 bootstrap 必须放在数据/preboot 卷（如 `/private/var/jb` 或 `/private/preboot`），与 rootless 越狱布局一致。
- 设备上挂载着 sealed 的 Developer Disk Image（`/System/Developer`）。

### 7.5 原生 iOS 27 上的二进制可用性

通过远程 `access(X_OK)` 与目录列举确认：`/usr/libexec/xpcproxy` 与 `/sbin/mount` 存在且可执行；`/usr/sbin/netstat` 存在且能 spawn；**原生 iOS 上不存在 `/bin/sh`、`/usr/bin/id`、`/usr/bin/env`**——测试借权执行时这一点非常关键（不能图省事跑 `sh -c id`，必须跑真实存在的工具，或用 `posix_spawn` file actions 重定向 stdout 拿结果）。

---

## 8. 第五阶段 — `24A437` AMFI 策略静态逆向

我们从精确的 `24A437` kernelcache 中提取 `com.apple.driver.AppleMobileFileIntegrity`（AMFI）并反汇编其策略函数，确认 `EPERM` 来源和真正敞开的口子。以下地址均为 **`24A437` 未加 slide 的内核虚拟地址**：

### 8.1 Developer Mode 状态由 monitor 持有，不在普通内核 `__DATA` 里

- AMFI 的 `canRunInvalid` 辅助函数（`0xfffffe0009238110`）通过调用一个导入函数检查 Developer Mode（导入桩 `0xfffffe0009251678`，经 chained fixups 解析到内核函数 `0xfffffe000b191728`）。
- 该内核函数读取全局字节指针（`developer_mode_enabled`）指向字节（`*ptr`）的 bit 0。按 XNU 头文件说明，该指针指向 **monitor/CSM 共享内存**（开机由 monitor 初始化，不在内核可写 `__DATA` 中）。
- 因此单有 `get-task-allow` 不够，必须在 Developer Mode 开启且其他签名/profile 检查通过时才生效。
- **我们的测试机 Developer Mode 已开启**（设备详情 `developerModeStatus: enabled`）。

### 8.2 CoreTrust 策略位与开发者签名分支

在 AMFI 的 `vnode_check_signature`（`0xfffffe00092357d8`）中：

- 有一处 CT policy 白名单掩码检查：
  `x8 = 0x18000001ff80; tst x9, x8` → 不命中则打印 `AMFI: '%s': unsuitable CT policy ...` 并拒绝。
- 对照 XNU 公开的 `CTEvaluate.h` 枚举：
  - `CORETRUST_POLICY_IPHONE_DEVELOPER = 1 << 7 = 0x80`
  - `CORETRUST_POLICY_IPHONE_APP_PROD = 1 << 8` … `CORETRUST_POLICY_TEST_FLIGHT_DEV = 1 << 15`
  - `CORETRUST_POLICY_IPHONE_DISTRIBUTION = 1 << 16 = 0x10000`
  - 第 `7..16` 位求和正好是 `0x1ff80`，所以 **`IPHONE_DEVELOPER` 和 `IPHONE_DISTRIBUTION` 都在这个白名单掩码内**。因此我们的 Ad Hoc `EPERM` **不能归因于这一条掩码判断本身**，拒绝发生在后续的 CoreTrust policy / 签名 / profile 组合校验里。
- 附近 `0x9236658` 有一处专门对掩码 **`0x90`**（`MAC_DEVELOPER 0x10 | IPHONE_DEVELOPER 0x80`）的检查——即开发者签名分支，受 Developer Mode 保护（若未开会打印 `has developer signature ... but developer mode is not enabled`）。
- `profile` 校验代码在 `ProvisionedDevices` 包含本机 UDID（或满足开发者模式条件）时通过。

### 8.3 Launch type 策略与已失效的「root installed」分支

- AMFI 按 launch type 选择策略对象：
  - **Launch type 0（`None`，普通 `posix_spawn` 默认）**：策略方法就是 `mov w0, #1; ret`（恒放行）。所以**默认 `posix_spawn` 的 launch type 策略根本不是拦截 `jbtool` 的原因**。
  - 设置 **Application** launch type 被限制为 `launchd` 专属（`Only launchd can set the application launch type`），非 `launchd` 进程若以 application 类型启动二进制会触发 `System process was launched as an application unexpectedly`。使用默认 launch type 0 不会走进这些特定分支。
- AMFI 里有一些乍一看很有希望的日志字符串——`"Root installed system service allowed: %s"` 和 `"Root installed sysdiagnose helper allowed: %s"`——但反汇编门控函数 `0xfffffe0009228990` 发现它被编译成了 **`mov w0, #0; ret`**（生产内核里的死代码）。先离线验证这一点，省下了拿手机白重启的次数。

### 8.4 系统二进制 entitlement 扫描

我们在设备上写了一个基于 `pread` 的 CodeSignature DER superblob 扫描器，扫了 448 个系统可执行文件（`/sbin`、`/bin`、`/usr/sbin`、`/usr/bin`、`/usr/libexec` 及浅层 `/System/Developer`）：

- **没有任何**系统二进制开启 `allow-jit=true`、`allow-unsigned-executable-memory=true` 或 `disable-library-validation=true`。
- 只有**一个**系统二进制（`/usr/libexec/dasd`，Apple 平台守护进程）带 `get-task-allow=true`。（平台二进制有这个 entitlement 并不代表它的库校验策略允许注入未签名 dylib。）

### 8.5 当前对 AMFI 这堵墙的判断

`0755` 的 Mach-O 用 **`iPhone Distribution`（Ad Hoc 分发）证书 + 匹配内嵌 profile** 签名仍稳定返回 `EPERM (1)`，说明：

1. Ad Hoc *分发*签名（profile 中 `get-task-allow=false`，CT policy 为 `IPHONE_DISTRIBUTION`）在此上下文下，不被允许以非 launchd 方式在常规 App 安装流程之外派生自定义代码。
2. 裸 ad-hoc（`codesign -s -`）+ `get-task-allow=true` 同样不被接受（无 CT 证书链、无 profile）。
3. AMFI 策略树里最值得测、且**尚未实测**的正向分支是：真正的 **Apple Development 开发证书**（对应 `CORETRUST_POLICY_IPHONE_DEVELOPER = 0x80`）+ 匹配的 **Development `.mobileprovision`**（含 `get-task-allow=true`），配合本机已开启的 **Developer Mode**（本机已满足）。

之前没能自动拉到 Development profile，是因为测试 Mac 上的 Xcode 没有登录 Apple ID 会话（`xcodebuild` 报 `No Accounts`）。要跑这个测试，前提是生成/下载一个与本机钥匙串里私钥匹配的 Development profile。

---

## 9. 通往真正 Rootless Bootstrap + Sileo 的剩余路线

我们明确拒绝沙盒版/jailed Sileo（Procursus Jailed / Switzach / Nyxian 容器类方案）——它们没有逃出 App 沙盒，也跑不了真正的系统插件。要达到真 rootless bootstrap + Sileo，还剩三道门：

1. **代码执行信任（AMFI / CoreTrust）**——*当前主要卡点*
   - **路线 A（下一步成本最低的实测）：** 拿到开发证书 + 匹配的 Development profile（本机有对应私钥）→ 签一个最小 `jbtool`（`get-task-allow=true`、内嵌 `mobileprovision`、在 `/private/var/jb` 设 `0755`）→ 用现成的 RemoteCall 在 `dtdeviceinfod` 里 `posix_spawn`。一次干净启动约 2 分钟即可出确定结论。
   - **路线 B（抓 AMFI 精确拒绝日志）：** 直接读 AMFI 为 `jbtool` 打印的那行精确 `IOLog` 原因，不再靠猜分支。第一次尝试用 bulk KRW 全扫 3 MB `__DATA` 太慢（小步长读取超时）；正确做法是直接定位内核日志环形缓冲区的指针，只读活跃的 ring 尾部。
   - **路线 C（最强但最难）：** **SPTM/TXM bypass**（或攻破信任缓存/代码签名监视器）。没有它，trustcache 注入和凭证直改依然不可行。
2. **以 root 部署 bootstrap**
   - 一旦自定义二进制能执行（或现有可信平台工具足够用），`dtdeviceinfod` 里的 root 文件操作已经现成可用。可以在 `/private/var/jb`（或 rootless preboot 路径）按正确属主、权限布置 bootstrap，并调用平台工具为 Sileo 做 `uicache` 注册。
   - 注意原生 iOS 没有 `/bin/sh` 和 coreutils，bootstrap 必须自带 Procursus 二进制——这又回到第 1 道门。
3. **用户态 bootstrap / launchd 集成与 Sileo**
   - 注册 launch daemon、在可信上下文 `posix_spawn`、向 App/SpringBoard 注入（SpringBoard RemoteCall 在本机已通）、以及如何干净挺过用户态重启。

---

## 10. 复现命令与源码索引

全部代码位于本仓库（`Zichao-xu/ADAM`）的 `main` / `air-27-bootstrap` 分支，集中在 `demo/app` 与 `sources/krw` / `sources/kpf`。

### 编译与签名

- Xcode 工程：`demo/Demo.xcodeproj`，scheme `Demo`，`ARCHS=arm64e`，编译期 `CODE_SIGNING_ALLOWED=NO`。
- 需要 `OTHER_SWIFT_FLAGS='$(inherited) -Xfrontend -disable-sandbox'`。
- 本地签名脚本（我们测试台上为 `/tmp/terminus-air-sign.sh`）：用 Ad Hoc profile 签 `Demo.app`，嵌入 gzip kernelcache、`jbtool` 各变体和 `libjbtool.dylib`。使用 DER entitlement 时 `codesign` 需加 `--generate-entitlement-der`。

### 运行模式（通过 `xcrun devicectl device process launch ... --console` 启动）

| 参数 | 用途 | 是否需要新跑 KRW |
| --- | --- | --- |
| `--jb-probe` | KRW 冒烟测试 + 沙盒 token 签发/验证 | 首次需要 |
| `--jb-exec-probe` | 列 `/bin`、`/sbin`、`/usr/*` 候选，测本地 spawn 与可执行 token 类 | 当前 boot 有 `.sbx_tokens.plist` 缓存则不需要 |
| `--jb-census` | 遍历 `allproc`，把 `pid / uid / comm / sandbox label slot` 写入 `Documents/census.txt` | 需要 |
| `--jb-ent-scan` | `pread` 扫描系统 Mach-O 签名 DER entitlement → `Documents/ent_scan.txt` | 不需要（用缓存 token） |
| `--jb-remote-probe --rc-target-name dtdeviceinfod --rc-thread-index 1 --rc-root-ops` | 完整借权 libc + `posix_spawn` 批量测试与线程恢复 | 需要——**每次干净开机只跑一次** |

推荐单次干净执行顺序：
1. 重启手机、解锁；`unlockedSinceBoot=true` 后等约 45–60 秒。
2. 若微信在跑，用 `devicectl device process terminate --pid <pid> --kill` 杀掉。
3. 带 `--jb-remote-probe ... --rc-root-ops` 启动 ADAM。
4. 日志出现 `INJECT ast=` 后，每秒运行一次 `xcrun devicectl device info processes` 唤醒 `dtdeviceinfod`，直到远程调用完成。
5. 看到 `RC DUO ROOT BATCH ...` 和 `remote getpid passed=1` 即本轮成功。远程调用中途不要强杀宿主机上的 `devicectl` console（那会把目标线程留在异常帧里，迫使下一轮重新重启）。

---

## 11. 风险与伦理说明

- 本研究在我们自有的设备上进行，利用本地 App 沙盒内执行与 USB 配对调试。Terminus 本身**不是**远程漏洞。
- 修改或注入系统守护进程可能导致内核 panic 或看门狗重启（`launchd` 测试时确实发生了）。我们选定的宿主 `dtdeviceinfod` 在多次测试中均干净恢复，除了我们显式写入 `/private/var/jb` 的几个文件外没有持久副作用。
- Terminus 漏洞已在 iOS 27.3 修复（Apple 安全公告在该版本列出了两个 Neural Engine 内存破坏修复）。让测试机停留在有漏洞的版本有真实安全代价；不要把存有敏感数据的主力机暴露给不可信 App。

---

## 12. 一句话总结

在 **SPTM 完好无损**的 A19 Pro / iOS 27.0（`24A437`）上：

- **内核 KRW：** 已打通。
- **文件沙盒逃逸：** 已打通。
- **Root 文件操作：** 已通过借权守护进程打通。
- **以 root 子进程执行 Apple 平台二进制：** 已打通并实测验证。
- **任意第三方二进制 / dylib 执行：** 仍被 AMFI 拦截。在这台已开 Developer Mode 的设备上测试 Apple 开发证书（`IPHONE_DEVELOPER`）profile + 证书组合，是下一个具体的实验。
