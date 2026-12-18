# gecko

本机安全异常只读检查（macOS / Linux）：**单个 Go 二进制 + 一个 agent skill**。

仓库：https://github.com/visla-us/machine-gecko

`gecko check --json` 一次性采集八类信号，输出结构化 JSON；agent 只根据这份 JSON 做解读和报告。
默认不联网、不调用 sudo、不修改系统、不写状态文件；所有输出字符串在打印前已做脱敏，避免敏感信息进入模型上下文。
唯一会写文件的操作是显式的 `gecko baseline save`（基线文件，权限 0600）。

Go 模块没有第三方依赖；从源码构建需要 Go 1.24.11+（也可直接用 Release 预编译二进制）。

## 安装

**方式一：curl Release 安装（推荐）**

```bash
curl -fsSL https://raw.githubusercontent.com/visla-us/machine-gecko/v0.1.0/install.sh | bash
```

脚本会依次下载对应平台的 `gecko-darwin-<arch>`、skill 包和 `SHA256SUMS`，核验 SHA-256 后安装并显示每一步。

**方式二：克隆后本地安装（需要本地改代码 / 本机有 Go 时）**

```bash
git clone https://github.com/visla-us/machine-gecko.git
cd machine-gecko
./install.sh
```

有 Go 1.24+ 就本地构建，否则使用 `dist/` 预编译包（`dist/` 不随仓库分发；正常克隆后需要 Go，或改用 Release 方式）。

- 默认安装二进制到 `~/.local/bin/gecko`（`GECKO_BIN_DIR` 可覆盖；兼容旧变量 `KABI_BIN_DIR`）
- skill 链接到 `~/.agents/skills/machine-gecko`；存在 `~/.claude` 时同时链接 `~/.claude/skills/machine-gecko`
- 卸载：`install.sh --uninstall`
- 如果使用 fork 或内部镜像，可用 `GECKO_RELEASE_BASE=...` 指向对应的 release 目录；版本可用 `GECKO_VERSION=0.1.0` 指定
- 可覆盖的变量：`GECKO_VERSION=0.1.0`、`GECKO_RELEASE_BASE=...`、`GECKO_BIN_DIR=...`、`GECKO_SKILLS_DIR=...`

## 使用

```bash
gecko check                       # 终端三段式输出：检查项 Checklist / 系统核心说明 / 分析报告
gecko check --json                # 给 agent / 脚本读取
gecko check --only persistence,listeners --json
sudo gecko check --json           # 以 root 运行（或 sudo -v 后 gecko check --sudo --json）
gecko baseline save               # 确认当前状态可信后保存关键文件基线
gecko check --json                # 基线存在时自动对比；--baseline PATH 指定，--no-baseline 关闭
```

当前版本 `0.1.0`。退出码：`0` 检查完成（无论是否有发现），`2` 参数或执行错误。

agent 在 pi / opencode / Codex / Cursor 等中直接问「检查一下这台电脑有没有安全问题」即可触发 skill。

## 设计原则

- **findings 只放与安全相关的问题**：可疑执行、对外暴露、持久化、远程访问、账号与登录、完整性、可疑授权。
- **防护配置不是 finding**：SIP / FileVault / Gatekeeper / 防火墙等状态单独放在 `posture[]`，只作加固建议，不和入侵混在一起。
- **开发工具噪音降级**：`go-build` 产物不报；缓存目录里带签名的程序（Playwright 等）只进 `info`；只有无签名缓存程序、临时/下载/隐藏目录、已删除的二进制才是 `high`。
- **区分"没查到"和"没问题"**：缺权限 / 缺工具时 `status=skipped` 或 `checks[].note` 说明，绝不当成空结果。

## 检查项

每个检查项的完整 finding kind、严重度、触发条件、证据字段与权限要求见 [CHECKS.md](CHECKS.md)。

`--only` 可用 ID，顺序也是报告里的顺序：

| ID | 内容 |
|---|---|
| `persistence` | macOS：`~/Library/LaunchAgents`、`/Library/LaunchAgents`、`/Library/LaunchDaemons` 的 plist（可疑路径、解释器内联代码、`curl\|sh`、`EnvironmentVariables` 里的 `DYLD_INSERT_LIBRARIES` 等注入）；`/etc/periodic/{daily,weekly,monthly}` 的所有者/权限/内容；`LoginHook`/`LogoutHook`；`sfltool dumpbtm` 的后台登录项（BTM）。两平台共用：用户 crontab、`/etc/crontab`、`/etc/cron.d/*`、`~/.ssh/authorized_keys(_2)` 公钥与选项。Linux 另有：用户与系统 systemd `.service` 的 `ExecStart*`、`.timer` 及其触发的服务单元、XDG autostart `.desktop`、`at` 队列任务 |
| `processes` | 可执行文件是否位于临时、下载、隐藏目录或已删除（macOS 附带 `codesign` 签名）；解释器是否运行可疑位置 / 已删除的脚本；编程助手是否带 `--dangerously-bypass-approvals-and-sandbox` / `--dangerously-skip-permissions` / `--yolo` 运行；附带运行时长 `uptime` |
| `listeners` | 非回环地址上的 TCP 监听（macOS `lsof`，Linux `ss`），附带 `cmdline`、`cwd`、`uptime`：识别文件服务暴露敏感目录、绑定失效 IP；回环监听只计数 |
| `privacy_grants` | macOS 用户 TCC 库里已允许的敏感授权：辅助功能、屏幕录制、输入监控、发送输入事件、完全磁盘访问、麦克风、摄像头。读不到 TCC 库（通常缺「完全磁盘访问权限」）时标记 `skipped` |
| `remote_access` | 运行中的远程桌面 / 远控程序（TeamViewer、AnyDesk、RustDesk、Chrome Remote Desktop、屏幕共享、VNC、xrdp、NoMachine、Splashtop、Parsec 等）；macOS 已安装的远程桌面类 App；VNC/RDP/TeamViewer 端口在非回环地址监听；sshd 非回环暴露及配置风险（`PermitRootLogin`、`PasswordAuthentication`、`PermitEmptyPasswords`，优先 `sshd -T`；macOS 上还会检查 launchd 按需监听 / Remote Login 启用状态）；`~/.ssh` 权限过宽 |
| `accounts_login` | macOS 本地用户 / 非 root UID 0 / 管理员组 / 来宾账户 / 自动登录；Linux `/etc/passwd` 非 root UID 0、空密码字段、`/etc/shadow` 空密码（可读时）、`sudo`/`wheel`/`admin` 组；两平台共用 `/etc/sudoers` 与 `sudoers.d` 的 `NOPASSWD` 规则、`last` 中的远程登录记录；Linux `lastb` 失败登录记录（读取 `/var/log/btmp` 需要 sudo） |
| `system_integrity` | `/etc/hosts` 非本地解析与敏感域名劫持；用户 shell rc 文件中的 `curl\|sh`、`DYLD_INSERT_LIBRARIES`/`LD_PRELOAD`、`base64 -d`、覆盖系统命令的 alias；`/etc/passwd`、`/etc/hosts`、`/etc/sudoers`、`/etc/ssh/sshd_config` 被任意用户可写；Linux `/etc/ld.so.preload` 非空；**基线对比**（关键文件内容/权限变化、新增、缺失）；Linux 包完整性校验（`dpkg -V` 或 `rpm -Va`，非配置文件被改动时报告，配置文件改动只计数） |
| `posture` | macOS：SIP、FileVault、Gatekeeper、应用防火墙、XProtect 版本；Linux：SELinux、AppArmor、ufw。只写 `posture[]`，不产生 finding |

### 权限（sudo）

默认以当前用户只读运行；读取 `/etc/sudoers`、`/etc/shadow`、执行 `sshd -T`、`lastb`、带权限的基线保存等需要 root。两种方式获取完整结果：

```bash
sudo gecko check --json                  # 直接以 root 运行
sudo -v && gecko check --sudo --json     # 先缓存 sudo 凭据，gecko 用 sudo -n 执行需要的读取
sudo gecko baseline save                 # 保存包含 sudoers/shadow 的完整基线
```

拿不到权限时，相关检查仍会运行可读的部分，并在 `checks[].note` 里说明哪些内容未读取（不会静默当作正常）。

### 文件篡改检测：基线对比

没有 root 也能检测部分篡改（world-writable、hosts 劫持、shell rc 注入等），但**内容被悄悄改写**只有基线才能发现：

- `gecko baseline save` 会对受监控的关键文件计算 SHA-256 与权限并保存到 `~/.local/state/gecko/baseline.json`（0600）：
  - 固定文件：`/etc/hosts`、`/etc/passwd`、`/etc/sudoers`、`/etc/ssh/sshd_config`、`~/.ssh/authorized_keys(_2)`；Linux 另有 `/etc/shadow`、`/etc/ld.so.preload`、`/etc/crontab`
  - 目录 glob：`/etc/sudoers.d/*`、`/etc/ssh/sshd_config.d/*.conf`、`/etc/cron.d/*`；Linux 另有 `/etc/systemd/system/*.service`、`~/.config/systemd/user/*.service`
- 之后每次 `gecko check` 自动对比并输出 `system_integrity.baseline_changed` / `baseline_added` / `baseline_missing`。权限/认证相关文件（sudoers、sshd_config、authorized_keys、passwd/shadow、cron、systemd unit 等）变化为 `high`，其余（如 `/etc/hosts`）为 `review`。
- 基线保存时读不到的文件会记入 `unreadable`，不会在后续误报为"新增"；未用 sudo 保存的基线建议之后用 sudo 重新保存。
- 只在你自己确认当前状态可信后保存基线；保存后正常修改 `/etc/hosts` 等也会被对比出来，属于预期行为。

### 判定规则摘要

- **进程二进制**：`临时/下载/隐藏目录`、已删除 → `high`；`缓存目录` 且签名 `signed`/`adhoc` → `info`，无签名 → `high`；`go-build*` 路径不报。同一可执行文件的多个进程合并为一条（`evidence.pids`）。无法解析出绝对路径的短暂/系统进程（裸名字）不报。
- **解释器脚本**：绝对路径脚本落在可疑目录 → `high`；脚本已不存在 → `review`；`python -m` / `-c`、node `-e` 等模块或内联模式不按脚本判定。
- **监听**：非回环监听默认 `info`；文件服务且 `served_dir` 为 `/tmp`、`/Users/Shared`、`~`、`~/.Trash`、`~/Downloads`、`~/Desktop`、`~/Documents`、`~/Library` 等敏感位置 → `high`，其它目录 → `review`；绑定到不属于本机的 IP → `review`；进程路径可疑 → `high`；无法归属 → `review`。
- **远程访问**：远程桌面/远控进程或对应端口处于非回环监听 → `review`；sshd 非回环暴露且允许密码登录 → `review`，仅密钥登录 → `info`；`PermitEmptyPasswords yes` → `high`，`PermitRootLogin yes` → `review`；`~/.ssh` 目录/`authorized_keys`/`config` 对同组或其他用户可读写 → `review`。
- **账号登录**：非 root UID 0、空密码账号 → `high`；`NOPASSWD` sudoers、guest/自动登录、远程登录历史、失败登录记录 → `review`；本地用户、管理员组 → `info`。
- **持久化**：仅当启动项 / 定时任务 / 服务 / 自启动 / periodic 脚本 / 登录钩子 / BTM 登录项执行临时或隐藏目录的程序、解释器内联代码、`curl|sh`、环境注入、权限可被非 root 写入等才报；普通第三方应用启动项不报。`authorized_keys` 有公钥记为 `info`，带 `command=`/`from=`/`permitopen=`/`tunnel=` 选项升为 `review`。
- **完整性**：敏感域名在 `/etc/hosts` 指向非回环地址 → `review`；shell rc 中 `curl|sh`、`DYLD_INSERT_LIBRARIES`/`LD_PRELOAD` → `high`，`base64 -d`、覆盖系统命令的 alias → `review`；关键系统文件 world-writable、Linux `/etc/ld.so.preload` 非空、关键系统二进制与包记录不一致 → `high`，其它包文件不一致 → `review`；基线变化/新增/缺失见上节；自定义 hosts 条目 → `info`。
- **隐私授权**：按服务汇总成 `info` 清单。

所有判定只用**本地可验证的事实**，不联网查威胁情报。

## JSON 结构（schema 1）

```json
{
  "schema": 1,
  "tool": "gecko",
  "version": "0.1.0",
  "collected_at": "2026-12-18T11:15:01+08:00",
  "host": {"os": "macos", "version": "15.8.1", "arch": "arm64", "hostname": "Example-Mac", "user": "alice"},
  "core": {
    "accounts": {"local_users": ["alice(501)"], "admin_members": ["_mbsetupuser", "alice", "root"], "guest_enabled": false, "sudoers_checked": false, "sudoers_nopasswd": 0, "remote_logins": 0},
    "remote": {"remote_login_enabled": false, "sshd_listening": [], "authorized_keys": 0, "ssh_permissions_ok": true, "remote_desktop_running": [], "remote_desktop_installed": []},
    "listeners": {"total": 32, "loopback": 28, "non_loopback": 4, "items": [{"addr": "*:8899", "port": 8899, "pid": 69220, "process": "Python", "served_dir": "/tmp", "uptime": "30d19h", "severity": "high", "kind": "listeners.exposed_file_server"}]},
    "persistence": {"launch_items": 5, "btm_items": 21, "cron_entries": 0},
    "integrity": {"hosts_entries": 0, "hosts_hijacks": 0, "shell_rc_flagged": 0, "baseline_loaded": false}
  },
  "checks": [
    {"id": "accounts_login", "description": "账号、权限与登录历史", "status": "ok", "note": "需要 sudo 权限读取 /etc/sudoers（可用 sudo gecko check…）", "findings": 2, "high": 0, "review": 0, "info": 2},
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
  "stats": {"processes": 712, "listeners_total": 32}
}
```

- `core`：确定性系统概览（`accounts` / `remote` / `listeners` / `persistence` / `integrity`），供报告第二部分直接展示，避免由模型猜测"正常态"事实。
- `checks[]`：每项带 `description`（中文说明）、`status`（`ok` | `skipped`，跳过时带 `reason`）、`findings` 总数与 `high`/`review`/`info` 分档计数；`note` 表示部分内容未读取（如需要 sudo）。**`skipped` / `note` 不等于通过。**
- `posture[].status`：`ok` | `disabled` | `unknown`。仅作加固建议。
- `findings[].severity`：`high` | `review` | `info`，输出按此顺序排序。
- `kind` 取值：
  - `persistence.suspicious_launch_item`、`suspicious_cron`、`suspicious_systemd_unit`、`suspicious_xdg_autostart`、`suspicious_at_job`、`suspicious_periodic_script`、`suspicious_login_hook`、`suspicious_btm_item`、`authorized_keys`、`authorized_keys_options`
  - `processes.suspicious_binary`、`suspicious_script`、`agent_unsandboxed`
  - `listeners.exposed`、`exposed_unknown_owner`、`exposed_untrusted`、`exposed_stale_bind`、`exposed_file_server`
  - `privacy_grants.<accessibility|screen_capture|input_monitoring|post_event|full_disk_access|microphone|camera>`
  - `remote_access.remote_desktop_running`、`remote_desktop_installed`、`remote_desktop_listening`、`sshd_exposed`、`sshd_weak_config`、`ssh_permissions`
  - `accounts_login.uid_zero`、`empty_password`、`local_users`、`admin_members`、`guest_enabled`、`auto_login`、`sudo_nopasswd`、`remote_login_history`、`failed_login_history`
  - `system_integrity.hosts_entries`、`hosts_hijack`、`shell_rc_suspicious`、`world_writable`、`ld_preload`、`baseline_changed`、`baseline_added`、`baseline_missing`、`package_modified`
- 每类检查的 finding 有上限（持久化 50、进程 30 组、监听 40、shell rc 10、sudoers 10、包完整性 20），避免输出撑爆上下文；`stats` 记录扫描总量（含 `periodic_scanned`、`btm_items`、`systemd_timers_scanned`、`xdg_autostart_scanned`、`at_jobs`、`baseline_files`、`dpkg_modified_files`/`rpm_modified_files` 等）。

## 终端输出与 agent 报告

`gecko check`（不带 `--json`）直接按三段输出：① 检查项 checklist 表格 + 覆盖不足；② 系统核心说明（账号与权限、远程访问、监听端口表、其他概况）；③ 分析报告（high / review / info、防护状态）。给人看的文本对用户名、IPv4、IPv6、主机名做部分打码（`al**`、`192.0.**.**`、`Ex***`），路径、端口、PID 不打码。agent 报告模板见 `skill/SKILL.md`，结构与打码规则一致。

## 脱敏

`internal/redact` 在输出前对 title / detail / evidence 里的所有字符串做清理（上限 400 字符）：

- PEM 私钥块、GitHub / OpenAI / Anthropic / Slack / AWS / Google / GitLab / npm / PyPI 等常见 token 格式、JWT、`Bearer` / `Basic` 头
- URL 里的 `user:pass@`、查询参数里的 token / key / signature
- `KEY=value` 形式的凭据环境变量（`TOKEN`、`SECRET`、`PASSWORD`、`API_KEY`、`ACCESS_KEY`、`COOKIE`、`SESSION` 等）
- `--token value`、`--password=value` 等命令行参数

脱敏按已知格式匹配，**不保证覆盖所有自定义格式**；倾向于多打码而不是漏打码。工具不读取私钥、keychain 内容、浏览器数据、环境变量值或无关文件内容。

## 安全边界

- 只读：不 kill、不删文件、不改配置、不自动修复。报告里的下一步只供用户自己执行。
- 无网络：不查威胁情报、不上传任何数据、无遥测。
- 无状态（除非显式 `baseline save`）：每次运行独立，基线文件由用户主动保存。
- sudo 仅在用户以 root 运行或显式传 `--sudo` 时使用，且只用于只读读取或 `baseline save`。
- 若机器已经被 root 完全控制，任何用户态工具的结果都不可信；这是所有本机检查的固有限制。

## 不在本版范围

浏览器扩展、出站连接、UDP 监听、自定义根证书 / 配置描述文件 / 系统扩展、macOS 认证日志 / 统一日志、从一台机器扫描内网其他主机、多机汇总、HTML 报告、Windows。

## 开发

```bash
go build -o gecko .
go vet ./...
go test ./...
GOOS=linux GOARCH=amd64 go build -o /tmp/gecko-linux .
```

skill 位于 `skill/SKILL.md`，`install.sh` 会把它软链接到 `~/.agents/skills/machine-gecko`。

新增/维护检查项的规范、严重度标准、常见坑与评审清单见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 发布（维护者）

```bash
VERSION=0.1.0 ./scripts/release.sh
```

输出到 `dist/`：`install.sh`、`gecko-darwin-arm64`、`gecko-darwin-amd64`、`gecko-linux-arm64`、`gecko-linux-amd64`、`machine-gecko-skill.tar.gz`、`SHA256SUMS`、`RELEASE_NOTES.md`。把这些文件上传到 https://github.com/visla-us/machine-gecko/releases 的 `v0.1.0` Release（tag 打完后 `git push origin master --tags`），即可用上面的 curl 方式安装；`install.sh` 下载后会先核对 `SHA256SUMS` 再安装。

发布新版本时：更新 `main.go` 的默认 `version`、`RELEASE_NOTES.md`、`install.sh` 与 `README.md` 中的版本号/地址，然后 `VERSION=x.y.z ./scripts/release.sh`、`git tag vx.y.z`、推送并上传 `dist/*`。
