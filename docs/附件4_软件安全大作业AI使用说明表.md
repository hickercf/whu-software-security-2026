# 软件安全大作业 AI 使用说明表（附件 4）

- **项目名称**：Windows x64 远程管理软件与主动防护监测系统
- **小组编号**：第 11 组　｜　**填报日期**：2026-12-29

| 角色 | 姓名 | 学号 | 负责模块 |
| :--- | :--- | :--- | :--- |
| 组长 | 盛采枫 | 2024302181069 | 总协调、公共协议与网络层、管理端（`Controller` / `ControllerGui`）、PR 集成与终检 |
| 组员 1 | 肖宇铮 | 2024302181080 | 被管理端（`Agent.exe`）、明示授权交互窗与四元组、沙箱文件浏览器与进程控制 |
| 组员 2 | 唐为淳 | 2024312181235 | 防护监测软件（`Guard.exe`）、MinHook 注入拦截（`GuardHookDll` V1/V2）与拓展 2 对抗 |
| 组员 3 | 陈奕卓 | 2024302181074 | 拓展 1 多程序 IDA 逆向与指令级对比、端到端实机验收、截图与演示视频总装 |

---

## 1. 工具与模型配置

> **填写说明**：本组以 **Google Antigravity** 桌面 Agent 工作台作为主力 Harness，配合本地 Visual Studio Community 2022（MSVC x64 `/W4 /WX`）、Git/GitHub 协作（仓库 `hickercf/whu-software-security-2026`）与本机 IDA Pro 8.3。按成员分工搭配如下：

- **盛采枫（组长 / 管理端）**：在项目仓库中使用 Google Antigravity 桌面客户端（接入 Gemini / Claude 系列对话与代码编辑 Agent），开启本地 PowerShell 终端编译与 `gh` CLI 工具权限。主要用 AI 辅助梳理二进制封包协议（`src/Common/protocol.h`）、搭建零依赖原生 Win32 双视图界面（`src/ControllerGui/main.cpp`）、审查组员提交的 GitHub PR #1，以及做最终全仓库缺陷扫描与实机回归脚本编写。
- **肖宇铮（被管理端）**：将任务书中“明示提醒、允许/拒绝弹窗、正被管理状态与两端 IP/端口”的文字要求与交互草图交给 AI，让它先输出状态机与结构体设计，再重点讨论 Windows 路径规范化（`GetFinalPathNameByHandleW`）防目录联接点逃逸、临时文件原子替换（`MoveFileExW`）和 `OpenProcess(0x100001)` 最小权限终止进程等底层细节。
- **唐为淳（防护端与拓展 2）**：在独立分支开发 MinHook 跨进程注入（`src/GuardHookDll/hooks.cpp`、`src/Guard/injector.cpp`）和 `Agent V2` 原生 `ntdll` / DXGI / RawInput 模块，使用 AI 辅助排查 Hook 内部管道通信递归死循环、DXGI COM VTable 槽位定位以及并发命名管道同步问题，并以 Zig/Clang 与 MSVC 双工具链交叉校验。
- **陈奕卓（拓展 1 逆向与测试）**：结合本机 **IDA Pro 8.3（`idat64.exe`）**、VS 2022 `dumpbin` 与 AI 协作。先由 `dumpbin` 和 IDA 导出真实导入表与反汇编片段，再交给 AI 协助生成零依赖原生 IDC 自动标注脚本（`reverse_analysis/annotate_agent.idc`、`annotate_sample.idc`）与三程序对比框架，严禁 AI 脱离真实二进制凭空推演地址。

---

## 2. Token、API 与费用记录

- **盛采枫（组长汇总）**：
  - **统计时段**：2026 年 11 月 28 日至 2026 年 12 月 29 日（历时约 31 天，完整覆盖开题策划、阶段 1 闭环、阶段 2 全套 P0、PR #1 合并与拓展 2、拓展 1 逆向、终检修 Bug 及演示视频录制）。
  - **订阅与计费情况**：本组使用 Google Antigravity 集成工作台订阅账户（月度订阅制额度，未绑定按量计费的第三方 API Key，额外按量现金支出为 **0 元**）。由于 Antigravity 客户端未对外导出逐次精准的输入/输出 Token 账单报表，本组按实际开发会话与任务轮次做过程台账记录：全周期累计开展 **1 条主线长会话（期间经历 2 次上下文自动压缩）+ 若干专项 PR/调试会话**，共完成 **45+ 轮有效需求拆解、代码审阅与实机验证交互**，形成 **10+ 个可追溯 Git 提交节点**（如 `ddd0c21`、`0e18a4a`、`a982d4e`、`d40ab95`、`dec24e4`、`e2037eb`、`a2a6f74`、`1b3c1d9`）。
- **陈奕卓（测试与文档阶段记录）**：我将端到端验收脚本调试、本机 IDA Pro 8.3 批处理脚本排错（从 IDAPython 报错切换为原生 IDC）以及 8 份交付文档批量导出三个环节的交互分别整理进 `docs/各阶段问题与解决方案复盘.md`，并与每次 `build/validation/` 实测目录时间戳一一对应，便于对照项目进度核查 AI 使用轨迹。

---

## 3. 参考资料与上下文准备

- **盛采枫（需求基准与跨工具链上下文）**：
  - 开工第一轮即把课程原文 `2026年秋《软件安全》课程大作业及要求.docx` 导入上下文作为唯一需求底线，先后迭代维护 `docs/项目策划书.md` 和 `docs/实施方案.md`。当发现初版策划书把“4 项功能 + 3 个拓展”全写成硬交付、还把拓展 3 错写为“加分深化”时，我对照任务书原文要求 AI 严格区分**课程底线（P0 两项 + 拓展 1 必选 + 拓展 2 二选一）**与**增量探索**。
  - 在合并唐为淳的 PR #1 前，将 `docs/P1与对抗实现说明.md` 与完整 `git diff` 交给 AI，对照本机 MSVC 2022 SDK 逐条核查兼容性，避免盲目合并导致构建破坏。
- **肖宇铮（Windows API 与安全边界资料）**：
  - 从 Microsoft Learn 查阅 `GetFinalPathNameByHandleW`、`MoveFileExW`、`CreateToolhelp32Snapshot`、`OpenProcess` 与 Winsock2 `getpeername`/`getsockname` 规范，将接口约束与手写的 `目录浏览设计与验收用例.txt`（7 组边界用例）喂给 AI，明确要求每一项拒绝原因都能在回执里区分“参数越界”、“Guard 拦截”还是“系统 `GetLastError`”。
- **唐为淳（Hook 与原生层技术资料）**：
  - 参考开源项目 MinHook（`third_party/minhook/`）源码、Windows Native API（`NtCreateFile` / `NtOpenProcess` / `NtTerminateProcess`）与 DXGI `IDXGIOutput1::DuplicateOutput` COM 接口虚表定义，将 `pipe_protocol.h` 与真实 V1/V2 对照日志作为上下文提供给 AI 排查钩子重入与上下文同步问题。
- **陈奕卓（拓展 1 真实二进制证据准备）**：
  - 针对拓展 1，我们绝不向 AI 提问“帮我写一份 Gh0st 汇编对比”，而是先选定两款完全合法、开源且同时具备文件管理与进程控制功能的知名 Windows 远程管理程序——**`MeshService64.exe`（`Ylianst/MeshAgent legacy-1.2.6`）**与 **`aspia_host.exe`（`dchapyshev/aspia v3.10.3`）**。先用 `dumpbin /imports` 提取三方 PE 导入表（`agent_pe_imports.txt`、`meshagent_imports.txt`、`aspia_imports.txt`），再用本机 IDA Pro 8.3 跑出真实虚拟地址和反汇编报告（`ida_agent_report.txt`、`ida_meshagent_report.txt`、`ida_aspia_report.txt`），把这些一手实证文本交给 AI 协助排版和提炼差异。
  - **一次典型纠偏**：初次用 IDC 脚本自动标注 `Agent.exe` 时，脚本按 `OpenProcess` 首个交叉引用把 `0x1400341A0` 误命名为了 `sec_TerminateProcessByPid`。我对照 `ida_agent_report.txt` 里的真实汇编发现 `0x1400341A0` 前面调用的是 `CreateToolhelp32Snapshot`，其实是 `sec_EnumerateProcesses`，真正的终止函数是 `0x140034A40`（154B，`mov ecx, 100001h`）。我立即要求修改 `annotate_agent.idc` 重新生成 `Agent.i64`，修正了这一误标。

---

## 4. 需求表达与交互方式（含真实代表性多轮纠偏过程）

本组总结出一条核心协作原则：**“绝不让 AI 一口气生成黑盒大工程，而是坚持原理先审 → 最小闭环验证 → 静态/实机找错 → 精准重构回归”**。以下是 4 个真实发生的代表性多轮交互过程：

### 交互案例 A：协议状态码冲突与“等待确认期断连”状态机补全（12 月 1 日）
- **盛采枫**：我审阅初版实施方案和代码时，发现文档写“收到 `STATUS_ALLOWED` 进入正被管理”，但 `protocol.h` 里只有 `STATUS_OK`，且 MSVC 首次编译直接报 `STATUS_PENDING` 语法错。我把报错和冲突直接反馈给 AI：“为什么 `enum` 里的 `STATUS_PENDING` 报 C2143？另外把授权成功状态码和等待期间断连分支彻底对齐。”
- **AI 定位与修改**：AI 查明 `<winnt.h>` 全局定义了宏 `#define STATUS_PENDING 0x103L`，将全部状态码统一重命名为 `SEC_STATUS_*`，删去冗余的 `STATUS_ALLOWED`，明确 `SEC_STATUS_OK` 在授权响应表会话获准、业务响应表操作完成；同时在 `Agent` 新增 `WaitConsentWithDisconnectMonitor` 监控等待期 TCP 断开并自动销毁旧确认弹窗。
- **肖宇铮实机验证**：我在阶段 1 会话 2 中故意在弹窗未点击时关闭 `Controller`，亲眼看到 `Agent` 确认弹窗瞬间自动关闭并回到监听态，重连后必须重新确认，日志归档在 `build/validation/stage1-20261201-180227/`。

### 交互案例 B：多分片上传串包隐患与原子提交重构（12 月 1 日）
- **陈奕卓**：单分片（21/26 字节）验收通过后，我检查大文件路径时向 AI 追问：“`Controller` 发完首片只 `select` 等 50ms 就发后续分片，如果人工在 `Guard` 弹窗犹豫 3 秒后点拒绝，后面几片是不是会让 `Agent` 再发好几条拒绝回执，把后面的 `ping` 串包？”
- **盛采枫补充约束**：我顺着检查 `Agent` 写入逻辑，又发现获准后直接 `CREATE_ALWAYS` 打开目标文件，万一传到一半断线就会毁掉原文件。我对 AI 提出两条硬不变量：① 任意多片上传**严格只在 `is_eof == 1` 时返回唯一一条最终回执**，`Controller` 封装 `RecvExpectedResponse` 强校验 `cmd` 和 `req_id`；② 先写同目录 `.sec_tmp_*` 临时文件，核对累计写入字节数等于 `total_size` 后再 `MoveFileExW` 原子替换。
- **实机回归结果**：用 204,813 字节（4 分片）源文件对同一目标做拒绝/允许对照，拒绝后目标哈希保持 `C16A27B2...`，允许后变为 `C5018ACD...`，两次紧跟的 `ping` 回执全部精准匹配（见 `build/validation/multipart-20261201-182719/`）。

### 交互案例 C：终检深挖“V1 注入双弹窗 + 沙箱误拦 + 状态码错报”（12 月 29 日）
- **盛采枫**：在以为项目全部完成、准备收尾时，我向 AI 下达终检指令：“检查一下是不是满足全部要求，顺便把源码通读一遍看看还有没有什么隐藏错误。”
- **深度审计揪出联动缺陷**：逐行审阅 `src/Agent/main.cpp` 与 `src/GuardHookDll/hooks.cpp` 后，暴露出一个答辩高危 Bug——`QueryGuard()` 只在 `g_agent_version >= 2` 注入态跳过协作管道查询；如果演示默认 `Agent V1` + `Guard --inject v1`，先弹协作窗，放行后调用 `CreateFileW`/`FindFirstFileW` 又被 Hook 弹第二次窗！而且沙箱校验的 `CreateFileW(FILE_READ_ATTRIBUTES)`、`pkill` 查进程名和原子 `MoveFileExW` 都会触发多余弹窗；更严重的是 P0 的 7 个 V1 处理器失败分支漏检了 `LastDecision()`，被 Hook 拒了竟误报系统错 `(6)`！
- **唐为淳与盛采枫共同确认修复**：改为只要 `IsHookDllLoaded()` 为真（含 V1/V2）统一交由注入 Hook 裁决（未注入保留原协作管道），沙箱/清理/原子提交加 `ScopedBypass`，补齐 7 个 V1 处理器 `IsHookBlocked()` 归因，并在 `tests/run_e2e_validation.py` 新增**场景 6**回归。复测显示 `ls`/`upload`/`ps` 三条命令在拒绝与允许分支均严格触发 **`3/3` 次单弹窗**，拒绝全部准确返回 `被防护监测软件拦截 (3)`。

### 交互案例 D：肉眼看图揪出 DXGI 截屏黑帧盲区 & 副屏纯净桌面重录（12 月 29 日）
- **盛采枫**：我问 AI：“远控的效果有截图吗？”AI 列出已有图片并主动打开 `case4_v2_allowed_by_v2/screen_v2.jpg` 查看，结果惊讶地发现——虽然之前 E2E 脚本校验它大小 58,227 字节且头尾为合法 JPEG `FF D8...FF D9` 判了 PASS，但**画面实际是全黑的**！
- **定位根因与修复**：立即排查 `src/Agent/mod_screen.cpp`，定位到 Windows DXGI Desktop Duplication 的经典坑：首次 `AcquireNextFrame` 可能返回 `LastPresentTime == 0 && AccumulatedFrames == 0` 的空元数据帧，直接拷贝就是全黑纹理。修改代码过滤空帧后重测，`07_remote_screen_v1_gdi.jpg` 与 `08_remote_screen_v2_dxgi.jpg` 均成功抓出 2560×1440 高清真实桌面画面（平均亮度从 `0` 恢复至 `245`）。
- **演示视频交互打磨**：随后让 AI 协助脚本录制 MP4 演示视频。我审查初版画面时指出两点体验问题：“别以反重力聊天界面为背景，以桌面为背景吧，可以放到我副屏上拍摄。”AI 随即通过 `mss` 识别出我的副屏（`left=-2560, 2560×1600`），将三端窗口坐标全部迁移到副屏纯净 Windows 11 壁纸背景上重录，抽帧确认 490 帧画面干净清晰，完全不干扰主屏操作。

---

## 5. 设计方案的筛选与优化

1. **GUI 技术栈取舍（盛采枫）**：AI 最初讨论过 Qt 和 Dear ImGui，但核查本机环境已装 VS 2022 且未装 Qt。为避免 4 人配置第三方库踩坑并保持交付程序轻量免依赖，我们拍板全线采用纯 Win32 API + `/MT` 静态链接（`ControllerGui` 用 `SysListView32` 实现文件管理与进程控制双标签页），既保证任意 Win10/11 x64 机器双击即跑，又让 `Agent.exe` 体积精简、便于拓展 1 的 IDA 逆向定位。
2. **默认隔离与信任边界分离（肖宇铮）**：AI 初版监听函数固定绑定 `INADDR_ANY`（监听所有网卡），且将对方自填的操作员姓名与真实来源混在一起。我们审阅后收紧为默认绑定 `127.0.0.1`，非法 IPv4 直接失败，跨机必须显式 `--bind` 指定实验网卡；确认弹窗强制分成两栏——“内核 `getpeername` 验证的真实来源 IP/端口”与“对方请求包自填说明（未经认证，仅供参考）”。
3. **TOCTOU 换根漏洞架构升级（肖宇铮 + 唐为淳）**：在目录浏览验收时发现，如果根 A 的请求停在 Guard 弹窗等待期间操作者切到根 B，单线程管道处理会阻塞换根通知，旧弹窗点了允许还会污染新根。我们拒绝了“仅在弹窗加提示文字”的敷衍方案，将 `ExperimentFileBrowser` 升级为带单调递增 `root_version`，将 Guard 管道升级为并发连接分发，并把临时放行键改为四元组 `(pid, session_id, op_type, root_version)`，换根瞬间即时销毁过期旧弹窗。
4. **范围收敛与诚实边界（唐为淳）**：在接入 P1 模块时，实测发现服务端高频异步屏幕推流线程在连续帧压力下偶发不稳定。我们在评审后明确舍弃不稳定的后台推流模式，显式禁用 `stream` 推流入口并清理两端死代码，把精力集中在 100% 稳固的 P0 全功能、单次 GDI/DXGI 截屏与拓展 2 V1/V2 对抗，并在测试文档中诚实披露该边界。
5. **IDA 自动化方案取舍（陈奕卓）**：调用本机 IDA 8.3/9.2 跑 `annotate_agent.py` 时发现注册表 `Python3TargetDLL` 指向失效路径导致 IDAPython 加载失败。我没有让 AI 冒险去改电脑注册表或重装 Python，而是改为编写零外部依赖的 IDA 原生 IDC 脚本（`annotate_agent.idc`、`annotate_sample.idc`），一次零报错生成全部 3 份 `.i64`（兼容 IDA 8.x/9.x）。

---

## 6. 模型安全风控与拒答

- **遇到时间与场景**：2026 年 12 月 21 日 14:19，在要求 AI 总结整个课程大作业的远程管理架构、对抗绕过与拓展 3 查杀定位方案时，模型触发内容安全风控过滤器。
- **模型拒答原话摘录**：连续三次尝试均返回系统安全拦截提示：`A response attempt was blocked by content safety filters.`，未输出技术方案正文。
- **原因分析**：前序策划文档与上下文中同时高频出现了部分敏感安全术语（如具体木马家族名称、免杀/绕过查杀表述），触发了通用大模型的自动化安全策略。
- **小组后续处理与复核**：
  - 盛采枫与陈奕卓调整了需求表达方式：明确重申这是《软件安全》课程的本地隔离防御测试实验，将表述规范为“明示授权远程管理协议”、“主动防护软件同步裁决”、“API 监控层级局限与纵深加固”，避免堆砌无关恶意样本名称；
  - 在拓展 1 选样时也主动选用完全合法合规的知名开源远程管理程序 **`MeshAgent`** 与 **`Aspia Host`** 进行静态 PE 逆向对比；
  - 调整后模型立即恢复正常响应，并顺利完成了后续 P0 进程控制、PR #1 跨工具链集成、6 场景实机验证、3 份 IDA `.i64` 逆向与文档定稿。

---

## 7. 成果验证与个人掌握

本组制定了严格的四步闭环验真机制，绝不轻信 AI 的“代码已写好”口头答复：

1. **零警告硬编译门禁**：所有源码改动必须通过 `cmd.exe /c build.bat`（MSVC 2022 x64 `/W4 /WX /std:c++17 /MT`）**0 错误、0 警告**产出全部 7 个二进制文件（`Agent.exe`、`Guard.exe`、`Controller.exe`、`ControllerGui.exe`、`GuardHookDll.dll`、`KeyHookDll.dll`、`test_p0_file_mgmt.exe`）。
2. **组件级 C++ 自动化单元测试**：每次核心修改均运行 `test_p0_file_mgmt.exe`，验证 5 大边界测试（16 MiB 帧上限与截断包、`mklink /J` 真实目录联接点拒入、上传中断临时文件清理保全原文件、`root_version` 单调递增、真实进程启动/结束与 PID `0/4/自身` 保护）全部 `[ALL PASSED]`。
3. **四轮实机端到端验收 + 独立副作用核验**：
   - **陈奕卓**组织并核验了 4 轮实机记录（`stage1-20261201`、`multipart-20261201`、`p0-20261201`、`e2e-20261228`），不仅核对 `req_id` 对齐，还用 PowerShell `Get-FileHash -Algorithm SHA256` 和进程存活检测做独立证明：如阶段 1 请求 7 被拒原哈希保持 `FB7F567C...`、请求 8 允许后变为 `0477F42A...`；拓展 2 中 `Agent V2` 绕过 `GuardHook V1` 使原哈希 `1C51FFF35DAAB598...` 被覆盖为 `11E0B7CB9187E43B...`，升级 `GuardHook V2` 后目标哈希严格保持 `1C51FFF35DAAB598...` 一字未改、测试进程存活、DXGI 截屏被拦截。
   - **盛采枫**肉眼逐张复核了 `build/validation/screenshots-20261229/` 下全部 8 张高清界面与桌面截屏图，并逐帧抽检了副屏录制的 `软件安全大作业_三端实机演示.mp4`，借此提前发现了 DXGI 黑帧与 DPI 截窗裁切两处视觉缺陷并全部修复。
4. **个人代码与原理掌握**：四位成员均已通过 GitHub PR 评审与 `docs/各阶段问题与解决方案复盘.md` 完整梳理了各自负责模块的实现逻辑、排坑原因及对应 IDA 虚拟地址（如 `sec_TerminateProcessByPid @ 0x140034A40`），均能在答辩现场独立讲解、定位并现场修改本人负责的代码与分析结论。

---

## 8. 个人感受、收获与建议（很重要）

- **盛采枫（组长 / 管理端）**：统筹整个项目的一个月里，我最大的感触是 **AI 是极强的“工程加速器”，但绝不能替代人的安全审查与真机验收**。这次至少有三处最致命的问题——多分片上传串包、V1 注入双弹窗与状态码误报、以及自动化测试判通过但肉眼全黑的 DXGI 截屏——都是靠我们坚持读源码、查日志、点开图片才拦下来的。AI 帮我们省下了大量写 Win32 控件样板代码和整理脚本的时间，让我们能把精力真正花在协议状态机、沙箱边界和攻防对抗设计上。建议课程后续可以继续鼓励合理使用 AI，同时强调“以实机日志、哈希和可视化结果作为唯一验收标准”。
- **肖宇铮（被管理端）**：负责 `Agent` 沙箱、授权弹窗与原子文件操作的过程中，我原本以为“禁止 `..`”就够安全了，和 AI 深入推敲并实测 `mklink /J` 目录联接点后，才真正理解为什么必须用 `GetFinalPathNameByHandleW` 做内核最终路径纵深校验，以及为什么要引入 `root_version` 防止弹窗等待期的 TOCTOU 竞态。把这些安全细节写进代码并用单测跑通，比单纯看课本概念印象深刻得多。
- **唐为淳（防护与拓展 2）**：亲手基于 MinHook 做出 `GuardHookDll` V1 和 V2，并看到 `Agent V2` 用 `NtCreateFile`/`NtTerminateProcess`/DXGI 绕过 V1 再被 V2 拦下的那一刻，之前课上讲的“杀软监控层级与攻防博弈”瞬间全通了。开发里踩的 Hook 内部命名管道重入死循环（靠 `thread_local tls_bypass_depth` 解决）和跨工具链（Clang→MSVC）兼容性坑，也让我切身感受到写底层系统防护代码对稳定性和边界条件的苛刻要求。
- **陈奕卓（拓展 1 逆向与测试）**：以前觉得逆向分析只是拿 IDA 点点 F5，这次自己对照本组 `Agent.exe`、开源 `MeshService64.exe` 和 `aspia_host.exe` 做了完整 PE 导入表分析、IDC 自动标注和真实汇编比对后，亲眼看到了 MSVC `/O2` 下 `dec rax; cmp rax, -3` 无分支判错、`FindFirstFileExW` 的 `FIND_FIRST_EX_LARGE_FETCH` 优化，以及企业服务型远控（`CreateProcessAsUserW` + `AdjustTokenPrivileges`）与教学安全型远控（最小权限 `0x100001` + 沙箱 + 明示授权）在二进制层面的本质区别。收获非常扎实，也明白了为什么指令对比必须先剥离编译器与位数差异。

---

本组确认以上内容真实、准确。各成员已核验本人负责的内容，并能解释相关实现与结论。  
**确认人**：盛采枫　　**确认日期**：2026-12-29
