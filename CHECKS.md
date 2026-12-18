# 当前检查项目录

本版本（v0.1.1）共 8 个检查项，按 `checks[]` 顺序列出。finding `kind` 的命名统一为 `<检查项 ID>.<事件>`；`posture` 不产生 finding，只写入 `posture[]`。新增/修改检查项的流程与规范见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 总览

| ID | 说明 | 平台 | 额外权限 | 主要数据来源 |
|---|---|---|---|---|
| `persistence` | 启动项、定时任务、SSH 公钥 | macOS / Linux | 读 `/etc/sudoers`（见 `accounts_login`） | launchd plist、crontab、cron.d、authorized_keys、systemd、XDG autostart、at、`sfltool dumpbtm`、`/etc/periodic`、LoginHook |
| `processes` | 可疑进程与解释器脚本 | macOS / Linux | 无 | `ps`（macOS 用 `lsof -d txt` 解析真实路径）/ `/proc`、`codesign`（仅可疑项） |
| `listeners` | 对外监听端口与服务 | macOS / Linux | 无（非 root 时 Linux 可能看不到其他用户进程） | `lsof -iTCP -sTCP:LISTEN` / `ss -ltnp`、`lsof -d cwd` / `/proc/*/cwd` |
| `privacy_grants` | macOS 隐私授权（TCC） | macOS（Linux skipped） | 完全磁盘访问权限（FDA，sudo 不能替代） | `~/Library/Application Support/com.apple.TCC/TCC.db`（sqlite3 只读） |
| `remote_access` | 远程桌面与远程登录 | macOS / Linux | `sshd -T` 需 root（否则解析 sshd_config） | 进程表、监听端口、`/Applications`、`sshd_config`、`launchctl print-disabled system`、`~/.ssh` |
| `accounts_login` | 账号、权限与登录历史 | macOS / Linux | `/etc/sudoers`、`/etc/shadow`、`lastb` 需 root | `dscl`、`defaults`、`/etc/passwd`、`/etc/group`、`last`、`lastb`、sudoers |
| `system_integrity` | 系统文件与基线完整性 | macOS / Linux | 基线/包校验部分需 root（sudoers、shadow） | `/etc/hosts`、shell rc 文件、stat 权限、`/etc/ld.so.preload`、基线文件、`dpkg -V` / `rpm -Va` |
| `posture` | 系统防护配置（加固建议） | macOS / Linux | `ufw status` 需 root | `csrutil`、`fdesetup`、`spctl`、`socketfilterfw`、`defaults`、`getenforce`、sysfs、`ufw` |

## persistence

**检查内容**：macOS 的 LaunchAgents/LaunchDaemons plist（可疑可执行路径、解释器内联代码 `-c`/`-e`、脚本位于可疑目录、`DYLD_INSERT_LIBRARIES`/`LD_PRELOAD` 环境注入）、`/etc/periodic/{daily,weekly,monthly}` 的所有者/权限/内容、`LoginHook`/`LogoutHook`、`sfltool dumpbtm` 已启用的 agent/daemon 登录项；两平台的 crontab/cron.d（`curl|sh`、base64、可执行路径落在可疑目录）；`~/.ssh/authorized_keys(_2)`；Linux 的 systemd `.service` ExecStart 与 `.timer` 触发的服务、XDG autostart `.desktop`、`at` 队列任务。

| kind | 严重度 | 触发条件 |
|---|---|---|
| `persistence.suspicious_launch_item` | high / review | 程序路径在临时/下载/隐藏目录或解释器执行内联代码 → high；解释器运行普通脚本 → review；环境注入 → high |
| `persistence.suspicious_cron` | high / review | 定时命令 `curl\|wget \| sh`、可执行路径可疑 → high；base64 解码 → review |
| `persistence.suspicious_systemd_unit` | high / review | `ExecStart*` 路径可疑或管道执行 → high；base64 → review（含 timer 触发的服务） |
| `persistence.suspicious_xdg_autostart` | high / review | `.desktop` 的 `Exec=` 同上（`Hidden=true` 跳过） |
| `persistence.suspicious_at_job` | high / review | `at` 任务脚本同上 |
| `persistence.suspicious_periodic_script` | high / review | periodic 脚本含 `curl\|sh`/环境注入 → high；非 root 所有或组/其他可写 → review |
| `persistence.suspicious_login_hook` | review | 配置了 `LoginHook` / `LogoutHook` |
| `persistence.suspicious_btm_item` | high | BTM 中已启用的 agent/daemon 指向可疑位置（仅 macOS） |
| `persistence.authorized_keys` | info | `authorized_keys` 中有公钥（只报数量/类型，不输出密钥内容） |
| `persistence.authorized_keys_options` | review | 公钥带 `command=` / `from=` / `permitopen=` / `tunnel=` 选项 |

## processes

**检查内容**：运行中进程的可执行文件是否位于临时/下载/缓存/隐藏目录或已删除（macOS 校验签名）；解释器（python/node/shell/ruby/perl/osascript）加载的绝对路径脚本是否位于可疑目录或已不存在；编程助手是否带绕过沙箱/审批的参数。

| kind | 严重度 | 触发条件 |
|---|---|---|
| `processes.suspicious_binary` | high / info | 临时/下载/隐藏目录、已删除、无签名缓存程序 → high；带 `signed`/`adhoc` 签名的缓存目录程序（如 Playwright）→ info；`go-build*` 产物不报。同一可执行文件合并（`pids`） |
| `processes.suspicious_script` | high / review | 脚本位于可疑目录 → high；脚本文件已不存在（但不在可疑目录）→ review |
| `processes.agent_unsandboxed` | review | 命令行含 `--dangerously-bypass-approvals-and-sandbox`、`--dangerously-skip-permissions`、`--yolo` |

## listeners

**检查内容**：非回环 TCP 监听（回环只计数），附带 `cmdline`、`cwd`、`uptime`；识别常见文件服务（`python -m http.server`、`npx serve`、`http-server`、`php -S` 等）实际服务的目录；识别绑定到不属于本机网卡 IP 的监听。

| kind | 严重度 | 触发条件 |
|---|---|---|
| `listeners.exposed` | info | 普通非回环监听（如开发调试服务） |
| `listeners.exposed_unknown_owner` | review | 无法确定监听所属进程（非 root 时 Linux 常见） |
| `listeners.exposed_untrusted` | high | 监听进程可执行文件位于可疑位置 |
| `listeners.exposed_stale_bind` | review | 绑定到一个当前不属于本机的 IP |
| `listeners.exposed_file_server` | high / review | 文件服务且 `served_dir` 为 `/tmp`、`/Users/Shared`、`~`、`~/.Trash`、`~/Downloads`、`~/Desktop`、`~/Documents`、`~/Library` 等敏感位置 → high；其它目录 → review |

## privacy_grants

**检查内容**：macOS 用户 TCC 库中已允许的敏感授权，按服务汇总客户端列表。读不到 TCC 库（缺 FDA）时整项 `skipped`，不会显示为空。

| kind | 严重度 | 服务 |
|---|---|---|
| `privacy_grants.accessibility` | info | 辅助功能（控制其他应用、读屏、模拟输入） |
| `privacy_grants.screen_capture` | info | 屏幕录制 |
| `privacy_grants.input_monitoring` | info | 输入监控（键盘/鼠标事件） |
| `privacy_grants.post_event` | info | 发送输入事件 |
| `privacy_grants.full_disk_access` | info | 完全磁盘访问 |
| `privacy_grants.microphone` | info | 麦克风 |
| `privacy_grants.camera` | info | 摄像头 |


## remote_access

**检查内容**：运行中的远程桌面/远控程序（TeamViewer、AnyDesk、RustDesk、Chrome Remote Desktop、screensharingd、ARDAgent、VNC、xrdp、NoMachine、Splashtop、ScreenConnect、LogMeIn、Parsec、Jump Desktop 等）；macOS 已安装的远程桌面类 `.app`；VNC(5900-5902)/RDP(3389)/TeamViewer(5938) 端口在非回环地址监听；sshd 非回环暴露与配置（`PermitRootLogin`、`PasswordAuthentication`、`PermitEmptyPasswords`，优先 `sshd -T`，否则解析 `sshd_config` 与 `sshd_config.d/*.conf`；macOS 结合端口 22、进程与 `launchctl print-disabled system` 识别 launchd 按需监听的 Remote Login）；`~/.ssh`、`authorized_keys`、`config` 权限。

| kind | 严重度 | 触发条件 |
|---|---|---|
| `remote_access.remote_desktop_running` | review | 远程桌面/远控程序正在运行 |
| `remote_access.remote_desktop_installed` | info | macOS `/Applications`、`~/Applications` 中匹配到远程桌面类应用 |
| `remote_access.remote_desktop_listening` | review | VNC/RDP/TeamViewer 端口在非回环地址监听 |
| `remote_access.sshd_exposed` | review / info | sshd 非回环暴露且允许密码登录（或无法读取配置）→ review；仅密钥登录 → info |
| `remote_access.sshd_weak_config` | high / review | `PermitEmptyPasswords yes` → high；`PermitRootLogin yes` → review |
| `remote_access.ssh_permissions` | review | `~/.ssh` 目录、`authorized_keys`、`config` 对同组或其他用户可读写（`mode & 077 != 0`） |

## accounts_login

**检查内容**：macOS 本地用户/非 root UID 0/管理员组/来宾账户/自动登录；Linux `/etc/passwd` 非 root UID 0/空密码字段/`sudo`、`wheel`、`admin` 组、`/etc/shadow` 空密码（可读时）；两平台 `/etc/sudoers` 与 `sudoers.d/*` 的 `NOPASSWD` 规则、`last` 中的远程登录记录；Linux `lastb` 失败登录（`/var/log/btmp` 需 root）。

| kind | 严重度 | 触发条件 |
|---|---|---|
| `accounts_login.uid_zero` | high | 除 root 外的 UID 0 账号 |
| `accounts_login.empty_password` | high | `/etc/passwd` 或 `/etc/shadow` 中密码字段为空（Linux） |
| `accounts_login.local_users` | info | 本地可登录用户清单 |
| `accounts_login.admin_members` | info | 管理员/特权组成员 |
| `accounts_login.guest_enabled` | review | macOS 来宾账户开启 |
| `accounts_login.auto_login` | review | macOS 配置了自动登录 |
| `accounts_login.sudo_nopasswd` | review | sudoers 含 `NOPASSWD` 规则（未读到时在 `checks[].note` 说明） |
| `accounts_login.remote_login_history` | review | `last` 中存在带来源主机的远程登录记录 |
| `accounts_login.failed_login_history` | review | `lastb` 有失败登录记录（Linux；需 sudo，读不到时写入 `note`） |

## system_integrity

**检查内容**：`/etc/hosts` 非本地解析与敏感域名劫持；用户 shell rc（`.zshrc`、`.zshenv`、`.zprofile`、`.bashrc`、`.bash_profile`、`.profile`、fish）中的下载管道执行、动态库注入、base64 解码、覆盖系统命令的 alias；`/etc/passwd`、`/etc/hosts`、`/etc/sudoers`、`/etc/ssh/sshd_config` 被任意用户可写；Linux `/etc/ld.so.preload`；包完整性（`dpkg -V` / `rpm -Va`，过滤无法校验的 `?????????`）；关键文件基线对比（`gecko baseline save` 后自动启用）。

| kind | 严重度 | 触发条件 |
|---|---|---|
| `system_integrity.hosts_entries` | info | `/etc/hosts` 有非本地条目 |
| `system_integrity.hosts_hijack` | review | 敏感域名（Apple/GitHub/npm/PyPI/Docker/AWS 等）被解析到非回环地址 |
| `system_integrity.shell_rc_suspicious` | high / review | `curl\|sh`、`DYLD_INSERT_LIBRARIES`/`LD_PRELOAD` 注入 → high；`base64 -d`、覆盖 `sudo`/`ssh`/`curl` 等命令的 alias → review |
| `system_integrity.world_writable` | high | 关键系统文件对任意用户可写 |
| `system_integrity.ld_preload` | high | `/etc/ld.so.preload` 非空（Linux） |
| `system_integrity.package_modified` | high / review | 已安装包文件与包记录不一致：关键系统二进制（sudo/sshd/passwd 等）→ high，其它文件 → review（Linux，`dpkg -V` 或 `rpm -Va`）；配置文件改动只计数 |
| `system_integrity.baseline_changed` | high / review | 关键文件内容或权限相对基线变化：sudoers、sshd_config、authorized_keys、passwd/shadow、ld.so.preload、cron、systemd 等 → high；`/etc/hosts` 等 → review |
| `system_integrity.baseline_added` | high / review | 基线之后新增了受监控文件（严重度同上） |
| `system_integrity.baseline_missing` | review | 基线中存在的受监控文件现在缺失 |

## posture（不产生 finding）

只写入 `posture[]`，每项 `status` 为 `ok` / `disabled` / `unknown`，供报告的「防护状态 / 加固建议」使用：

- macOS：`sip`、`filevault`、`gatekeeper`、`firewall`、`xprotect`（版本号）
- Linux：`selinux`、`apparmor`、`firewall`（ufw）

## 报告中的状态字段

- `checks[].status`：`ok` 或 `skipped`（带 `reason`）；`note` 表示部分内容因权限/工具缺失未读取。
- `posture[].status`：`ok`、`disabled`、`unknown`。
- `findings[].severity`：`high` > `review` > `info` 排序输出。
- `core`：面向用户展示的正常态概览（`accounts`、`remote`、`listeners`、`persistence`、`integrity`），字段定义见 `internal/model/model.go`。

## JSON 结构（schema 1）

```json
{
  "schema": 1,
  "tool": "gecko",
  "version": "0.1.1",
  "collected_at": "2026-12-18T11:15:01+08:00",
  "host": {"os": "macos", "version": "15.8.1", "arch": "arm64", "hostname": "Example-Mac", "user": "alice"},
  "core": {
    "accounts": {"local_users": ["alice(501)"], "admin_members": ["_mbsetupuser", "alice", "root"], "guest_enabled": false, "sudoers_checked": false, "sudoers_nopasswd": 0, "remote_logins": 0},
    "remote": {"remote_login_enabled": false, "sshd_listening": [], "authorized_keys": 0, "ssh_permissions_ok": true, "remote_desktop_running": [], "remote_desktop_installed": []},
    "listeners": {"total": 29, "loopback": 25, "non_loopback": 4, "items": [{"addr": "*:8899", "port": 8899, "pid": 69220, "process": "Python", "served_dir": "/tmp", "uptime": "30d19h", "severity": "high", "kind": "listeners.exposed_file_server"}]},
    "persistence": {"launch_items": 5, "btm_items": 21, "cron_entries": 0},
    "integrity": {"hosts_entries": 0, "hosts_hijacks": 0, "shell_rc_flagged": 0, "baseline_loaded": false}
  },
  "checks": [
    {"id": "accounts_login", "description": "账号、权限与登录历史", "status": "ok", "note": "需要 sudo 权限读取 /etc/sudoers（请在终端运行 sudo \"$(command -v gecko)\" check --json 获取提权后的结果）", "findings": 2, "high": 0, "review": 0, "info": 2},
    {"id": "privacy_grants", "description": "macOS 隐私授权（TCC）", "status": "skipped", "reason": "无法读取 TCC 权限库…", "findings": 0, "high": 0, "review": 0, "info": 0}
  ],
  "posture": [
    {"name": "sip", "status": "ok", "detail": "enabled"},
    {"name": "filevault", "status": "disabled", "detail": "off"}
  ],
  "findings": [
    {
      "kind": "listeners.exposed_file_server",
      "check": "listeners",
      "severity": "high",
      "title": "非回环文件服务：*:8899 (pid 69220 Python)",
      "detail": "…",
      "evidence": {"addr": "*:8899", "port": 8899, "pid": 69220, "cmdline": "python3 -m http.server 8899 --directory /tmp", "cwd": "/private/tmp", "served_dir": "/tmp", "uptime": "30d19h"}
    }
  ],
  "stats": {"processes": 637, "listeners_total": 29}
}
```

- `core`：面向用户展示的正常态概览；`checks[]`：`status`（`ok`/`skipped`）、`description`、`findings` 与 `high`/`review`/`info` 计数、`note`；`posture[]` 仅加固建议；`findings[]` 按 `high` > `review` > `info` 排序；`stats` 为采集计数。
- 所有输出字符串在打印前经过 `internal/redact` 脱敏与截断（上限 400 字符）。
