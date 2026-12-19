# 当前采集项目录（v0.2.1 / schema 2）

本版本（v0.2.1，JSON schema 2）共 10 个采集项，按 `checks[]` 顺序列出。每个采集项同时产出两部分信息：
1. **结构化事实清点（`core`）**：启动项与定时任务全量清单（含目标脚本摘录与真验签）、非系统第三方进程去重清单（含父进程与真验签）、对外监听端口与已建立外连、TCC 隐私授权明细、剪贴板工具与历史存储元信息（不读正文）、远程访问与 `sshd_config`/`ProxyCommand`、账号与登录、系统代理/自定义根证书/系统扩展/描述文件、已安装应用真验签、资源与流量 Top 30，供终端展示与 LLM 语义研判；
2. **本地离线规则线索（`findings[]`）**：`kind` 统一为 `<检查项 ID>.<事件>`，作为确定性硬特征兜底（`posture` 不产生 finding，只写入 `posture[]`）。

新增/修改采集项的流程与规范见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 总览

| ID | 说明 | 平台 | 额外权限 | 主要数据来源 |
|---|---|---|---|---|
| `persistence` | 启动项、定时任务、SSH 公钥 | macOS / Linux | macOS BTM 需 root；root 下读全用户 crontab | launchd plist、`codesign` 真验签、目标脚本静态扫描、crontab/cron.d、`authorized_keys` 元数据、systemd、XDG autostart、`at`、`sfltool dumpbtm`（仅 root 档）、`/etc/periodic`、LoginHook |
| `processes` | 可疑进程、解释器脚本与第三方进程 | macOS / Linux | 无 | `ps`（含 `%cpu`/`cputime`/`rss` + `lsof -d txt`）/ `/proc`、父进程映射、非系统进程并发 `codesign` 真验签 |
| `listeners` | 对外监听端口与已建立外连 | macOS / Linux | 非 root 时 Linux 可能看不到其他用户进程 | `lsof -iTCP -sTCP:LISTEN` & `ESTABLISHED` / `ss -ltnp` & `-tnp`、`lsof -d cwd` / `/proc/*/cwd` |
| `privacy_grants` | macOS 隐私授权（TCC） | macOS（Linux skipped） | 完全磁盘访问权限（FDA，sudo 不能替代） | `~/Library/Application Support/com.apple.TCC/TCC.db`（sqlite3 只读） |
| `clipboard` | 剪贴板管理工具、历史存储与后台监听 | macOS / Linux | 无 | 进程表、`/Applications` & `~/Applications`、常见剪贴板历史文件 `os.Stat` 元信息（绝不读内容） |
| `remote_access` | 远程桌面、远程登录与 SSH 配置 | macOS / Linux | `sshd -T` 需 root（否则解析 sshd_config） | 进程表、监听端口、`/Applications`、`sshd_config`、`launchctl print-disabled system`、`~/.ssh` 权限与 `config` |
| `accounts_login` | 账号、权限与登录历史 | macOS / Linux | `/etc/sudoers`、`/etc/shadow`、`lastb` 需 root | `dscl`、`defaults`、`/etc/passwd`、`/etc/group`、`last`、`lastb`、sudoers |
| `system_integrity` | 系统文件、信任配置与应用签名 | macOS / Linux | 基线/包校验部分需 root（sudoers、shadow） | `/etc/hosts`、shell rc、stat 权限、`scutil --proxy`、`security dump-trust-settings`、`systemextensionsctl`、`profiles`、`/Applications` & `~/Applications` 并发 `codesign` 真验签、`/etc/ld.so.preload`、基线文件、`dpkg -V` / `rpm -Va` |
| `resources` | 系统负载、磁盘、CPU、内存与进程流量 | macOS / Linux | Linux `/proc/*/io` 读其他用户需 root | `ps`/`/proc`（累计 CPU、瞬时 CPU、RSS）、`statfs`、`sysctl`/`/proc/loadavg`、macOS `nettop`、Linux `/proc/net/dev` & `/proc/*/io` |
| `posture` | 系统防护配置（加固建议） | macOS / Linux | `ufw status` 需 root | `csrutil`、`fdesetup`、`spctl`、`socketfilterfw`、`defaults`、`getenforce`、sysfs、`ufw` |

## persistence

**采集内容**：
- 全量写入 `core.persistence.items`（上限 200）与 `core.persistence.authorized_keys`（仅密钥类型、注释、选项，不含密钥体）；
- macOS：LaunchAgents/LaunchDaemons plist（含 `codesign -dv` + `codesign --verify` 真验签与 `verify_error`）、`/etc/periodic/{daily,weekly,monthly}` 异常项、`LoginHook`/`LogoutHook`、root 档非 `/System/` 已启用 BTM 后台项；
- 两平台：crontab/cron.d、对启动项/定时任务指向的本地文本脚本（≤ 128KB，自动跳过二进制）穿透扫描外链/下载/注入/反弹 shell 行写入 `script_hits`；
- Linux：systemd `.service` / `.timer`、XDG autostart `.desktop`、`at` 队列任务。

**BTM 仅在 root 档运行**：普通用户执行 `sfltool dumpbtm` 可能弹系统授权框，默认运行必须零交互，所以跳过并在 `checks[].note` 写明覆盖缺口。root 下 crontab 改为直接读取所有用户的 crontab 文件。

| kind | 严重度 | 触发条件 |
|---|---|---|
| `persistence.suspicious_launch_item` | high / review | 程序路径在临时/下载/隐藏目录或解释器执行内联代码 → high；解释器运行普通脚本 → review；环境注入 → high |
| `persistence.invalid_signature` | high | 启动项可执行文件存在代码签名但 `codesign --verify` 校验失败（`invalid`，附 `verify_error`） |
| `persistence.suspicious_script_content` | high | 启动项或定时任务指向的本地脚本文本内含 `curl\|sh`、动态库注入或反弹 shell 特征 |
| `persistence.suspicious_cron` | high / review | 定时命令 `curl\|wget \| sh`、可执行路径可疑 → high；base64 解码 → review |
| `persistence.suspicious_systemd_unit` | high / review | `ExecStart*` 路径可疑或管道执行 → high；base64 → review（含 timer 触发的服务） |
| `persistence.suspicious_xdg_autostart` | high / review | `.desktop` 的 `Exec=` 同上（`Hidden=true` 跳过） |
| `persistence.suspicious_at_job` | high / review | `at` 任务脚本同上 |
| `persistence.suspicious_periodic_script` | high / review | periodic 脚本含 `curl\|sh`/环境注入 → high；非 root 所有或组/其他可写 → review |
| `persistence.suspicious_login_hook` | review | 配置了 `LoginHook` / `LogoutHook` |
| `persistence.suspicious_btm_item` | high | BTM 中已启用的 agent/daemon 指向可疑位置（仅 macOS，root 档） |
| `persistence.authorized_keys` | info | `authorized_keys` 中有公钥（只报数量/类型/元数据，不输出密钥内容） |
| `persistence.authorized_keys_options` | review | 公钥带 `command=` / `from=` / `permitopen=` / `tunnel=` 选项 |

## processes

**采集内容**：
- 折叠 OS 原生系统路径后按可执行文件聚合去重，写入 `core.processes.items`（上限 80），附带父进程链路（`parent`）、进程数、运行时长与 macOS 并发 `codesign` 真验签结果（`signature`/`signer`/`team_id`/`verify_error`）；
- 离线特征检查：可疑路径或已删除二进制、解释器加载的可疑/已删除脚本、编程助手免沙箱/审批参数、代码签名校验失败。

| kind | 严重度 | 触发条件 |
|---|---|---|
| `processes.suspicious_binary` | high / info | 临时/下载/隐藏目录、已删除、无签名缓存程序 → high；带 `signed`/`adhoc` 签名的缓存目录程序（如 Playwright）→ info；`go-build*` 产物不报。同一可执行文件合并（`pids`） |
| `processes.suspicious_script` | high / review | 脚本位于可疑目录 → high；脚本文件已不存在（但不在可疑目录）→ review |
| `processes.agent_unsandboxed` | review | 命令行含 `--dangerously-bypass-approvals-and-sandbox`、`--dangerously-skip-permissions`、`--yolo` |
| `processes.invalid_signature` | high | 非系统运行中进程的代码签名校验失败（`invalid`，附 `verify_error`） |

## listeners

**采集内容**：
- **对外监听（`core.listeners`）**：非回环 TCP 监听（回环只计数），附带 `cmdline`、`cwd`、`parent`、`uptime`、客观标签 `tag`；识别常见文件服务实际服务的目录；识别绑定到不属于本机网卡 IP 的失效绑定。
- **对外已建立连接（`core.outbound`）**：按进程聚合非回环 `ESTABLISHED` TCP 连接（回环只计数），附带 `parent`、连接数、最多 8 个去重远端 `IP:Port` 样本（上限 40 组）。

| kind | 严重度 | 触发条件 |
|---|---|---|
| `listeners.exposed` | info | 普通非回环监听（如开发调试服务） |
| `listeners.exposed_unknown_owner` | review | 无法确定监听所属进程（非 root 时 Linux 常见） |
| `listeners.exposed_untrusted` | high | 监听进程可执行文件位于可疑位置 |
| `listeners.exposed_stale_bind` | review | 绑定到一个当前不属于本机的 IP |
| `listeners.exposed_file_server` | high / review | 文件服务且 `served_dir` 为 `/tmp`、`/Users/Shared`、`~`、`~/.Trash`、`~/Downloads`、`~/Desktop`、`~/Documents`、`~/Library` 等敏感位置 → high；其它目录 → review |
| `listeners.outbound_untrusted` | high | 可疑路径进程主动建立非回环 TCP 外连 |
| `listeners.outbound_shell` | high | 交互式 shell（`sh`/`bash`/`zsh` 等）直接持有非回环 TCP 连接（典型反弹 shell 特征） |

## privacy_grants

**采集内容**：macOS 用户 TCC 库中已允许的 7 类敏感授权，写入 `core.privacy.grants` 并同步产出 `info` 清点。读不到 TCC 库（缺完全磁盘访问权限）时整项 `skipped`，不会显示为空。

| kind | 严重度 | 服务 |
|---|---|---|
| `privacy_grants.accessibility` | info | 辅助功能（控制其他应用、读屏、模拟输入） |
| `privacy_grants.screen_capture` | info | 屏幕录制 |
| `privacy_grants.input_monitoring` | info | 输入监控（键盘/鼠标事件） |
| `privacy_grants.post_event` | info | 发送输入事件 |
| `privacy_grants.full_disk_access` | info | 完全磁盘访问 |
| `privacy_grants.microphone` | info | 麦克风 |
| `privacy_grants.camera` | info | 摄像头 |

## clipboard

**采集内容**：
- 运行中与已安装的剪贴板工具（区分专用剪贴板管理器 `manager` 与含剪贴板历史功能的效率启动器 `launcher`），写入 `core.clipboard.running` 与 `core.clipboard.installed`；
- 常见剪贴板管理工具本地历史存储文件的 `os.Stat` 元信息（`tool`、`path`、`size_bytes`、`mode`、`mod_time`、`loose_perm`），写入 `core.clipboard.history_files`；
- 非剪贴板管理器的后台剪贴板监听/轮询进程（如 `wl-paste --watch`、shell/解释器循环调用 `pbpaste`/`xclip -o`/`xsel -o`/`NSPasteboard`/`pyperclip`、长驻剪贴板读取命令），写入 `core.clipboard.watchers`。
- **严格隐私红线**：不调用 `pbpaste`/`xclip`/`wl-paste` 读取当前剪贴板，也不打开或读取任何历史存储文件的内容。

| kind | 严重度 | 触发条件 |
|---|---|---|
| `clipboard.manager_running` | info | 专用剪贴板管理器正在运行（效率启动器仅记录清点不触发此 finding） |
| `clipboard.history_loose_permissions` | review | 本地剪贴板历史存储文件对同组或其他用户可读/可写（`mode & 077 != 0`） |
| `clipboard.watcher_process` | high / review | 脚本循环轮询读取剪贴板或可疑路径进程监听剪贴板 → high；`wl-paste --watch` 或其他长驻剪贴板读取进程 → review |

## remote_access

**采集内容**：运行中及已安装的远程桌面/远控程序；VNC(5900-5902)/RDP(3389)/TeamViewer(5938) 非回环监听；sshd 非回环暴露与有效配置（`core.remote.sshd_config`，优先 `sshd -T`，否则解析 `sshd_config` 与 `sshd_config.d/*.conf`；macOS 结合端口 22、进程与 `launchctl print-disabled system`）；`~/.ssh`、`authorized_keys`、`config` 权限及 `~/.ssh/config` 中的 `ProxyCommand`/`LocalCommand`（`core.remote.ssh_proxy_commands`）。

| kind | 严重度 | 触发条件 |
|---|---|---|
| `remote_access.remote_desktop_running` | review | 远程桌面/远控程序正在运行 |
| `remote_access.remote_desktop_installed` | info | macOS `/Applications`、`~/Applications` 中匹配到远程桌面类应用 |
| `remote_access.remote_desktop_listening` | review | VNC/RDP/TeamViewer 端口在非回环地址监听 |
| `remote_access.sshd_exposed` | review / info | sshd 非回环暴露且允许密码登录（或无法读取配置）→ review；仅密钥登录 → info |
| `remote_access.sshd_weak_config` | high / review | `PermitEmptyPasswords yes` → high；`PermitRootLogin yes` → review |
| `remote_access.ssh_permissions` | review | `~/.ssh` 目录、`authorized_keys`、`config` 对同组或其他用户可读写（`mode & 077 != 0`） |
| `remote_access.ssh_proxy_command` | review | `~/.ssh/config` 包含 `ProxyCommand` 或 `LocalCommand` 指令 |

## accounts_login

**采集内容**：macOS 本地用户/非 root UID 0/管理员组/来宾账户/自动登录；Linux `/etc/passwd` 非 root UID 0/空密码字段/`sudo`、`wheel`、`admin` 组、`/etc/shadow` 空密码（可读时）；两平台 `/etc/sudoers` 与 `sudoers.d/*` 的 `NOPASSWD` 规则（`core.accounts.sudoers_rules`）、`last` 中的远程登录记录（`remote_login_samples`）；Linux `lastb` 失败登录（`failed_login_samples`，`/var/log/btmp` 需 root）。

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

**采集内容**：
- `/etc/hosts` 非本地解析（`core.integrity.hosts_custom`）与敏感域名劫持；
- 用户 shell rc（`.zshrc`、`.zshenv`、`.zprofile`、`.bashrc`、`.bash_profile`、`.profile`、fish）中的危险行（`shell_rc_hits`）；
- `/etc/passwd`、`/etc/hosts`、`/etc/sudoers`、`/etc/ssh/sshd_config` world-writable 权限；
- 系统网络代理（macOS `scutil --proxy` / Linux 代理环境变量与 `/etc/environment`，写入 `proxies`）与自定义受信任根证书（macOS `security dump-trust-settings` / Linux 自定义 CA 目录，写入 `custom_root_cas`）；
- macOS 系统扩展（`systemextensionsctl list` → `system_extensions`）、配置描述文件（`profiles list` → `profiles`）、`/Applications` 与 `~/Applications` 全量并发 `codesign` 真验签清单（`core.apps`，附 `verify_error`）；
- Linux `/etc/ld.so.preload` 与包完整性（`dpkg -V` / `rpm -Va`，过滤无法校验的 `?????????`）；
- 关键文件基线对比（`gecko baseline save` 后自动启用）。

| kind | 严重度 | 触发条件 |
|---|---|---|
| `system_integrity.hosts_entries` | info | `/etc/hosts` 有非本地条目 |
| `system_integrity.hosts_hijack` | review | 敏感域名（Apple/GitHub/npm/PyPI/Docker/AWS 等）被解析到非回环地址 |
| `system_integrity.shell_rc_suspicious` | high / review | `curl\|sh`、`DYLD_INSERT_LIBRARIES`/`LD_PRELOAD` 注入 → high；`base64 -d`、覆盖 `sudo`/`ssh`/`curl` 等命令的 alias → review |
| `system_integrity.world_writable` | high | 关键系统文件对任意用户可写 |
| `system_integrity.ld_preload` | high | `/etc/ld.so.preload` 非空（Linux） |
| `system_integrity.proxy_configured` | review | 系统配置了启用的 HTTP/HTTPS/SOCKS/PAC 网络代理 |
| `system_integrity.custom_root_ca` | review | 系统/用户信任库存在自定义受信任根证书 |
| `system_integrity.profiles_installed` | review | macOS 已安装配置描述文件（`profiles list`） |
| `system_integrity.app_invalid_signature` | high | macOS 已安装应用代码签名校验失败（`invalid`，附 `verify_error`） |
| `system_integrity.app_unsigned` | review | macOS 已安装应用完全无代码签名（`unsigned`） |
| `system_integrity.package_modified` | high / review | 已安装包文件与包记录不一致：关键系统二进制（sudo/sshd/passwd 等）→ high，其它文件 → review（Linux，`dpkg -V` 或 `rpm -Va`）；配置文件改动只计数 |
| `system_integrity.baseline_changed` | high / review | 关键文件内容或权限相对基线变化：sudoers、sshd_config、authorized_keys、passwd/shadow、ld.so.preload、cron、systemd 等 → high；`/etc/hosts` 等 → review |
| `system_integrity.baseline_added` | high / review | 基线之后新增了受监控文件（严重度同上） |
| `system_integrity.baseline_missing` | review | 基线中存在的受监控文件现在缺失 |

## resources

**采集内容**：系统负载（`load_avg`）、根/主目录磁盘使用率（`disks`），以及按可执行文件聚合后的 Top 30 累计 CPU（`top_cpu`，含 `cpu_time_sec`、`avg_cpu_pct`、`cpu_pct`）、Top 30 内存占用（`top_memory`，`rss_mb`）、Top 30 进程累计网络流量（macOS `nettop` → `top_network`，含 `bytes_in`/`bytes_out`）或 Top 30 进程磁盘 I/O（Linux `/proc/*/io` → `top_disk_io`）与网卡累计流量（`net_interfaces`）。

| kind | 严重度 | 触发条件 |
|---|---|---|
| `resources.sustained_high_cpu` | review | 非系统路径且无官方开发者签名的程序运行 ≥ 10 分钟且持续高 CPU（平均 ≥ 50% 或瞬时 ≥ 80%） |
| `resources.disk_nearly_full` | review | 根分区或主目录所在磁盘使用率 ≥ 95% |

## posture（不产生 finding）

只写入 `posture[]`，每项 `status` 为 `ok` / `disabled` / `unknown`，供「防护状态 / 加固建议」使用：

- macOS：`sip`、`filevault`、`gatekeeper`、`firewall`、`xprotect`（版本号）
- Linux：`selinux`、`apparmor`、`firewall`（ufw）

## 报告中的状态字段

- `checks[].status`：`ok` 或 `skipped`（带 `reason`）；`note` 表示部分内容因权限/工具缺失未读取；`duration_ms` 是该采集项耗时。
- `posture[].status`：`ok`、`disabled`、`unknown`。
- `findings[].severity`：`high` > `review` > `info` 排序输出（本地离线规则命中的客观特征线索，不代表最终安全结论）。
- `core`：结构化全量事实清点（`accounts`、`remote`、`listeners`、`outbound`、`persistence`、`processes`、`privacy`、`clipboard`、`apps`、`resources`、`integrity`），完整定义见 [model.go](internal/model/model.go)。
- `--format jsonl` 每完成一项输出一行 `{"type":"check",…}`（含该项的 `findings` / `posture` / `scanned` / `duration_ms`），最后一行是 `{"type":"summary",…}`。

## JSON 结构（schema 2）

```json
{
  "schema": 2,
  "tool": "gecko",
  "version": "0.2.1",
  "collected_at": "2026-12-18T23:30:00+08:00",
  "host": {"os": "macos", "version": "15.8.1", "arch": "arm64", "hostname": "Example-Mac", "user": "alice"},
  "core": {
    "accounts": {"local_users": ["alice(501)"], "admin_members": ["_mbsetupuser", "alice", "root"], "guest_enabled": false, "sudoers_checked": false, "sudoers_nopasswd": 0, "remote_logins": 0},
    "remote": {"remote_login_enabled": false, "sshd_listening": [], "authorized_keys": 1, "ssh_permissions_ok": true, "ssh_proxy_commands": [], "remote_desktop_running": [], "remote_desktop_installed": []},
    "listeners": {"total": 29, "loopback": 28, "non_loopback": 1, "items": [{"addr": "*:8899", "port": 8899, "pid": 69220, "process": "Python", "parent": "/bin/zsh(1200)", "served_dir": "/tmp", "uptime": "30d19h", "tag": "文件服务(敏感目录)", "severity": "high", "kind": "listeners.exposed_file_server"}]},
    "outbound": {"total": 12, "loopback": 20, "items": [{"pid": 1450, "process": "node", "exe": "/opt/homebrew/bin/node", "parent": "/sbin/launchd(1)", "count": 2, "remotes": ["93.184.216.34:443"], "uptime": "3d2h"}]},
    "persistence": {
      "launch_items": 5, "cron_entries": 0,
      "items": [{"kind": "launchd", "name": "com.example.agent", "scope": "user", "path": "/Users/alice/Library/LaunchAgents/com.example.agent.plist", "program": "/usr/local/bin/agent", "run_at_load": true, "signature": "signed", "signer": "Developer ID Application: Example", "script_hits": []}],
      "authorized_keys": [{"file": "/Users/alice/.ssh/authorized_keys", "key_type": "ssh-ed25519", "comment": "alice@laptop"}]
    },
    "processes": {"total": 520, "system_skipped": 450, "items": [{"name": "OrbStack", "exe": "/Applications/OrbStack.app/Contents/MacOS/OrbStack", "parent": "/sbin/launchd(1)", "count": 2, "pids": [410, 412], "uptime": "2d3h", "signature": "signed", "signer": "Developer ID Application: Orbital Labs"}]},
    "privacy": {"checked": true, "grants": [{"service": "kTCCServiceAccessibility", "label": "辅助功能", "count": 1, "clients": ["com.example.tool"]}]},
    "clipboard": {"running": [{"name": "Maccy", "category": "manager", "pid": 512, "exe": "/Applications/Maccy.app/Contents/MacOS/Maccy", "parent": "/sbin/launchd(1)", "uptime": "3d2h"}], "installed": ["/Applications/Maccy.app"], "history_files": [{"tool": "Maccy", "path": "/Users/alice/Library/Containers/org.p0deje.Maccy/Data/Library/Application Support/Maccy/Storage.sqlite", "size_bytes": 147456, "mode": "0600", "mod_time": "2026-12-18T15:10:00Z"}]},
    "apps": {"total": 40, "unsigned_or_invalid": 1, "items": [{"name": "ExampleTool", "path": "/Applications/ExampleTool.app", "signature": "invalid", "verify_error": "file modified: /Applications/ExampleTool.app/Contents/Resources/helper.sh"}]},
    "resources": {
      "load_avg": "2.10 2.45 2.30",
      "disks": [{"mount": "/", "total_gb": 926.4, "used_gb": 412.5, "used_pct": 44.5}],
      "top_cpu": [{"name": "OrbStack", "exe": "/Applications/OrbStack.app/Contents/MacOS/OrbStack", "count": 2, "cpu_pct": 1.2, "cpu_time_sec": 3600, "avg_cpu_pct": 2.1, "rss_mb": 420, "uptime": "2d3h", "signature": "signed"}],
      "top_memory": [{"name": "OrbStack", "exe": "/Applications/OrbStack.app/Contents/MacOS/OrbStack", "count": 2, "rss_mb": 420}],
      "top_network": [{"name": "OrbStack", "exe": "/Applications/OrbStack.app/Contents/MacOS/OrbStack", "count": 2, "bytes_in": 104857600, "bytes_out": 5242880, "signature": "signed"}]
    },
    "integrity": {"hosts_entries": 1, "hosts_hijacks": 0, "hosts_custom": ["192.0.2.5 internal.corp"], "shell_rc_flagged": 0, "proxies": [], "custom_root_cas": [], "system_extensions": [{"category": "com.apple.system_extension.network_extension", "bundle_id": "io.tailscale.ipn.macsys.network-extension", "name": "Tailscale Network Extension", "team_id": "W5364U7YZB", "state": "activated enabled", "enabled": true}], "baseline_loaded": false}
  },
  "checks": [
    {"id": "accounts_login", "description": "账号、权限与登录历史", "status": "ok", "note": "需要 root 权限读取 /etc/sudoers", "findings": 2, "high": 0, "review": 0, "info": 2, "duration_ms": 94},
    {"id": "privacy_grants", "description": "macOS 隐私授权（TCC）", "status": "skipped", "reason": "无法读取 TCC 权限库…", "findings": 0, "high": 0, "review": 0, "info": 0, "duration_ms": 2}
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
      "evidence": {"addr": "*:8899", "port": 8899, "pid": 69220, "parent": "/bin/zsh(1200)", "cmdline": "python3 -m http.server 8899 --directory /tmp", "cwd": "/private/tmp", "served_dir": "/tmp", "uptime": "30d19h"}
    }
  ],
  "stats": {"processes": 520, "processes_third_party": 69, "listeners_total": 29, "outbound_non_loopback": 12, "apps_scanned": 40}
}
```

- 所有输出字符串在打印前经过 `internal/redact` 脱敏与截断（上限 400 字符）。
