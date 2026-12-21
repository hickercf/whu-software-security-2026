# 2026年秋《软件安全》课程大作业（whu-software-security-2026）

> **合规声明**：本仓库所有程序、实验脚本与分析文档仅用于《软件安全》课程防护测试与教学交流，全程在本地隔离回环（`127.0.0.1`）或隔离虚拟机中运行，严禁用于任何恶意目的。

---

## 一、项目结构与当前进度（P0 核心功能已全量实现并编通）

```text
.
├── docs/                  # 项目策划书、详细实施方案及后续交付文档
│   ├── 项目策划书.md
│   └── 实施方案.md
├── src/
│   ├── Common/            # 共享通信协议 (protocol.h)、网络封装、Guard 管道协议、目录/进程编解码
│   ├── Agent/             # 被管理端 (Win32 GUI, TCP Server, 默认隔离监听 127.0.0.1:9527)
│   │                      #   - file_browser: 实验根目录沙箱、防链接穿透、root_version 绑定
│   │                      #   - proc_manager: 进程快照枚举、启动与安全结束进程
│   ├── Guard/             # 防护/监测软件 (Win32 GUI, 并发命名管道同步裁决、30s超时拒绝、审计日志)
│   ├── Controller/        # 管理端 CLI (ls/upload/download/exec/ps/pstart/pkill/ping/disconnect)
│   └── ControllerGui/     # 管理端 Win32 GUI (文件管理 + 进程控制双视图，断连自动清空视图)
├── tests/                 # 组件级与边界单元测试 (test_p0_file_mgmt.cpp)
├── build/validation/      # 各阶段实机验收记录、原始日志与界面截图
└── build.bat              # Visual Studio 2022 x64 (/W4 /WX) 一键构建脚本
```

---

## 二、本地构建与测试（Windows x64 / VS 2022）

1. **构建全部可执行程序**（输出至 `bin\x64\`）：
   ```bat
   build.bat
   ```
   > 提示：若组员本机 Visual Studio 2022 安装路径不同，请检查 `build.bat` 顶部的 `vcvars64.bat` 路径或在 **x64 Native Tools Command Prompt for VS 2022** 中编译。
2. **运行核心组件单测**：
   - `tests/test_p0_file_mgmt.cpp` 覆盖目录列表帧上限编解码、实验根沙箱与防链接穿透、`root_version` 追踪及原子替换校验。

---

## 三、四人 Git 协作规范

- **主分支 `main`**：始终保持 `/W4 /WX` 可编译通过；合并前至少在本地跑通 `build.bat` 与相关单测。
- **个人功能分支建议**：
  - 成员 A（管理端）：`feat/controller`
  - 成员 B（被管理端）：`feat/agent`
  - 成员 C（防护与拓展 2）：`feat/guard`
  - 成员 D（拓展 1 逆向与测试文档）：`feat/reverse-and-docs`
- **提交要求**：
  - 禁止提交编译生成的 `.exe`、`.obj`、根目录临时 `.log` 与 `testdata/`；
  - 每次联调通过后，将验收记录、原始日志和关键截图按日期归档至 `build/validation/`，便于后续直接编写测试文档与附件 4。
- **详细方案索引**：见 [docs/项目策划书.md](docs/项目策划书.md) 与 [docs/实施方案.md](docs/实施方案.md)。
