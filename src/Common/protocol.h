#pragma once

#include <cstdint>

// ============================================================================
// 《软件安全》课程大作业 - 远程管理软件共享通信协议定义 (x64)
// 说明：
//   1. 管理端 (Controller) 与被管理端 (Agent) 共用本头文件，确保帧格式与枚举完全一致。
//   2. 所有定长结构体均采用 1 字节对齐 (#pragma pack(1))，消除编译器填充字节差异。
//   3. 字符串字段在网络传输中统一采用 UTF-8 编码，Windows 本地调用时再转换为 UTF-16。
// ============================================================================

namespace sec {

constexpr uint32_t PROTO_MAGIC       = 0x53454336;       // "SEC6" 帧起始魔数
constexpr uint16_t PROTO_VERSION     = 1;                // 协议版本号
constexpr uint32_t PROTO_MAX_PAYLOAD = 16 * 1024 * 1024; // 单帧最大载荷 16 MB（防畸形包 OOM）
constexpr uint16_t DEFAULT_AGENT_PORT = 9527;            // 被管理端默认监听端口

// 指令类型枚举
enum CmdType : uint16_t {
    // 0x00xx：会话管理与明示授权
    CMD_AUTH_REQ           = 0x0001, // 管理端发起连接/管理请求
    CMD_AUTH_RESP          = 0x0002, // 被管理端回复（待确认 / 允许 / 拒绝）
    CMD_HEARTBEAT          = 0x0003, // 心跳保活
    CMD_DISCONNECT         = 0x0004, // 主动断开管理通知

    // 0x01xx：文件管理
    CMD_FILE_DRIVES_REQ    = 0x0101, // 请求枚举逻辑盘符
    CMD_FILE_DRIVES_RESP   = 0x0102,
    CMD_FILE_LIST_REQ      = 0x0103, // 请求列举指定目录（Payload: UTF-8 路径）
    CMD_FILE_LIST_RESP     = 0x0104,
    CMD_FILE_DOWNLOAD_REQ  = 0x0105, // 请求下载指定文件（Payload: UTF-8 路径）
    CMD_FILE_DOWNLOAD_DATA = 0x0106, // 文件分片数据（FileChunkHeader + 数据）
    CMD_FILE_UPLOAD_DATA   = 0x0107, // 上传文件分片（FileUploadHeader + 路径 + 数据）
    CMD_FILE_UPLOAD_RESP   = 0x0108,
    CMD_FILE_EXEC_REQ      = 0x0109, // 远程执行指定文件（Payload: UTF-8 路径）
    CMD_FILE_EXEC_RESP     = 0x010A,

    // 0x02xx：进程控制
    CMD_PROC_LIST_REQ      = 0x0201, // 请求获取当前进程列表
    CMD_PROC_LIST_RESP     = 0x0202,
    CMD_PROC_START_REQ     = 0x0203, // 请求启动进程（Payload: UTF-8 命令行）
    CMD_PROC_START_RESP    = 0x0204,
    CMD_PROC_KILL_REQ      = 0x0205, // 请求结束指定 PID 进程（Payload: uint32_t pid）
    CMD_PROC_KILL_RESP     = 0x0206,

    // 0x03xx：屏幕监控与鼠标控制
    CMD_SCREEN_CAPTURE_REQ = 0x0301, // 请求单次截屏
    CMD_SCREEN_FRAME       = 0x0302, // 屏幕帧数据（ScreenFrameHeader + JPEG 字节流）
    CMD_SCREEN_STREAM_CTRL = 0x0303, // 开启/停止实时屏幕流（ScreenStreamCtrlPayload）
    CMD_MOUSE_EVENT        = 0x0304, // 远程鼠标控制事件（MouseEventPayload）

    // 0x04xx：键盘记录
    CMD_KEYLOG_CTRL        = 0x0401, // 开启/停止键盘记录（uint8_t enable: 1=开, 0=关）
    CMD_KEYLOG_CTRL_RESP   = 0x0402,
    CMD_KEYLOG_DATA        = 0x0403, // 增量推送键盘记录日志（UTF-8 文本块）
};

// 统一响应状态码（严格区分“送达待确认”、“用户允许/拒绝”、“防护软件拦截”）
// 注意：使用 SEC_STATUS_* 前缀以避免与 Windows winnt.h 中的 STATUS_PENDING 宏冲突。
enum StatusCode : uint32_t {
    SEC_STATUS_OK              = 0, // 双重语义：在 CMD_AUTH_RESP 中表示会话获准进入“正被管理”；在业务最终响应中表示操作执行完成
    SEC_STATUS_PENDING         = 1, // 请求已送达被管理端，正在等待用户点击“允许/拒绝”
    SEC_STATUS_USER_DENIED     = 2, // 被管理端用户主动点击了“拒绝”
    SEC_STATUS_GUARD_BLOCKED   = 3, // 操作被防护监测软件 (Guard) 拦截并拒绝
    SEC_STATUS_UNAUTHORIZED    = 4, // 当前会话尚未获得被管理端授权，禁止执行业务指令
    SEC_STATUS_INVALID_PARAM   = 5, // 参数非法或路径不存在
    SEC_STATUS_ERROR           = 6, // 底层 Win32 API 执行失败（可附带错误信息文本）
};

#pragma pack(push, 1)

// 固定 20 字节协议包头：每条 TCP 消息均由 PacketHeader + payload_len 字节载荷组成
struct PacketHeader {
    uint32_t magic;       // 必须为 PROTO_MAGIC
    uint16_t version;     // 必须为 PROTO_VERSION
    uint16_t cmd;         // 指令类型 (CmdType)
    uint32_t req_id;      // 请求序号，用于追踪一次完整交互并与 Guard 审计日志对齐
    uint32_t status;      // 状态码 (StatusCode)
    uint32_t payload_len; // 紧随其后的变长载荷字节数
};

// 认证请求载荷：管理端向被管理端表明身份与说明
// 注意：operator_name 与 note 均由对端自行填写，Agent 确认窗口必须与 socket 真实来源 IP/端口分开展示。
struct AuthReqPayload {
    char operator_name[64]; // 管理端自填操作员名称 (UTF-8, '\0' 结尾，仅供参考)
    char note[128];         // 管理端自填请求说明 (UTF-8, '\0' 结尾，仅供参考)
};

// 目录条目类型（用于 CMD_FILE_LIST_RESP）
enum FileEntryType : uint8_t {
    FILE_ENTRY_FILE = 1, // 普通文件
    FILE_ENTRY_DIR  = 2, // 普通子目录
    FILE_ENTRY_LINK = 3, // 目录符号链接 / 联接点（首版仅显示，关闭继续导航）
};

// 认证响应载荷：被管理端返回当前主机名与状态说明
struct AuthRespPayload {
    char host_name[64];     // 被管理端计算机名 (UTF-8, '\0' 结尾)
    char message[128];      // 提示信息 (UTF-8, '\0' 结尾)
};

// 目录列表响应头（后跟 rel_dir_len 字节 UTF-8 规范相对路径 + entry_count 条 FileListEntryHeader + name）
struct FileListRespHeader {
    uint32_t entry_count;            // 当前层直接子项总数
    uint16_t rel_dir_len;            // 规范相对路径字节数（如 "."、"子目录"）
    uint64_t generated_utc_filetime; // 响应生成时的 UTC FILETIME
};

// 单条目录项定长头（后跟 name_len 字节 UTF-8 名称）
struct FileListEntryHeader {
    uint8_t  entry_type;             // FileEntryType
    uint16_t name_len;               // 条目名称 UTF-8 字节数
    uint64_t size_bytes;             // 文件字节数（目录与链接固定为 0）
    uint64_t mtime_filetime;         // 最后修改时间（Windows 原生 UTC FILETIME）
};

// 文件下载分片头（后跟 data_len 字节文件内容）
struct FileChunkHeader {
    uint64_t total_size;    // 文件总字节数
    uint64_t offset;        // 本分片在文件中的起始偏移
    uint32_t data_len;      // 本分片实际数据长度
    uint8_t  is_eof;        // 1 表示最后一个分片，0 表示后续还有分片
};

// 文件上传分片头（后跟 path_len 字节 UTF-8 目标路径 + data_len 字节文件内容）
struct FileUploadHeader {
    uint64_t total_size;    // 文件总字节数
    uint64_t offset;        // 本分片起始偏移（0 表示新建/覆盖文件）
    uint16_t path_len;      // 目标路径字节数
    uint32_t data_len;      // 本分片数据字节数
    uint8_t  is_eof;        // 1 表示上传完成
};

// 进程列表响应头（后跟 entry_count 条 ProcListEntryHeader + name + path）
struct ProcListRespHeader {
    uint32_t entry_count;            // 进程总数
    uint64_t generated_utc_filetime; // 快照生成时间 (Windows UTC FILETIME)
};

// 单条进程信息定长头（后跟 name_len 字节 UTF-8 进程名 + path_len 字节 UTF-8 完整镜像路径）
struct ProcListEntryHeader {
    uint32_t pid;                    // 进程 ID
    uint32_t parent_pid;             // 父进程 ID
    uint16_t name_len;               // 进程名 UTF-8 字节数
    uint16_t path_len;               // 镜像路径 UTF-8 字节数（无权限获取时为 0）
};

// 结束进程请求载荷
struct ProcKillReqPayload {
    uint32_t pid;                    // 待结束的目标进程 PID
};

// 屏幕流控制载荷
struct ScreenStreamCtrlPayload {
    uint8_t  enable;        // 1=开启实时屏幕流，0=关闭
    uint8_t  fps;           // 目标帧率（建议 2 ~ 15）
    uint8_t  jpeg_quality;  // JPEG 压缩质量（10 ~ 95，推荐 65）
};

// 屏幕帧头（后跟 JPEG 压缩图像数据）
struct ScreenFrameHeader {
    uint32_t width;         // 屏幕原始宽度（像素）
    uint32_t height;        // 屏幕原始高度（像素）
    uint32_t jpeg_size;     // 紧随其后的 JPEG 字节数
};

// 鼠标事件类型
enum MouseAction : uint8_t {
    MOUSE_MOVE        = 1,
    MOUSE_LEFT_DOWN   = 2,
    MOUSE_LEFT_UP     = 3,
    MOUSE_RIGHT_DOWN  = 4,
    MOUSE_RIGHT_UP    = 5,
    MOUSE_WHEEL       = 6,
};

// 远程鼠标控制载荷（坐标使用 0~65535 归一化，自动适配不同分辨率与 DPI）
struct MouseEventPayload {
    uint8_t  action;        // MouseAction
    uint16_t norm_x;        // 归一化 X 坐标 [0, 65535]
    uint16_t norm_y;        // 归一化 Y 坐标 [0, 65535]
    int16_t  wheel_delta;   // 滚轮滚动量（仅 MOUSE_WHEEL 有效）
};

#pragma pack(pop)

static_assert(sizeof(PacketHeader) == 20, "PacketHeader 必须严格为 20 字节");

} // namespace sec
