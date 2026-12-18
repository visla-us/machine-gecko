# gecko

本机安全异常只读检查（macOS / Linux）：**单个二进制 + 一个 agent skill**。

仓库：https://github.com/visla-us/machine-gecko

## 为什么用 gecko

直接让 agent 自己跑 `ps`、`lsof`、`launchctl`、`sshd` 做安全检查，会有几个问题：

- **信息泄漏给 LLM**：原始输出（命令行里的 token、环境变量、路径、用户名等）会整段进入模型上下文。gecko 先在本地做规则判定和凭据脱敏，只把结构化 JSON 交给模型。
- **慢且不稳定**：模型每轮现查命令、自己解析输出，耗时长，结果还会随会话变化。gecko 一次采集只需几秒（主要耗时在读取 macOS 后台任务），同样的输入结果确定、可复现、有单元测试。
- **检查不可控**：让模型临时决定查什么、怎么判，漏检和误报都无法审计。gecko 的检查项、严重度和证据格式写死在 Go 代码里，可以 review 和测试。
- **越权和误操作风险**：agent 为了查全容易尝试 `sudo`、读取敏感文件甚至“顺手修复”。gecko 只读、不联网、不自动修复；缺权限就如实标 `skipped`/`note`，sudo 由用户在自己的终端输入密码。

gecko 把“采事实”和“解释”分开：**二进制负责只读采集、规则判定和脱敏，agent/LLM 只负责解读、提问和写报告**。

## Quick Start

```bash
# 1. 安装（或覆盖更新）
curl -fsSL https://github.com/visla-us/machine-gecko/releases/latest/download/install.sh | bash

# 2. 手动运行检查
gecko check          # 终端三段式报告
gecko check --json   # JSON 输出（给脚本或 agent）

# 3. 需要完整结果（sudoers 等）时，在自己的终端输入密码
sudo "$(command -v gecko)" check
```

**在 agent 中使用**：安装脚本已把 skill 链接到 agent 的技能目录，在 pi / opencode / Claude Code / Codex / Cursor 里直接说：

> 帮我检查一下这台电脑有没有安全问题

agent 会运行 `gecko check --json` 并给出同样的三段式报告（**检查项 Checklist → 系统核心说明 → 分析报告**）；需要 root 的项目它会给出可复制命令，由你在自己的终端运行后把报告路径发回去，密码不经过模型。详见下文「在 agent 中」。

可选：确认当前状态可信后保存关键文件基线 `gecko baseline save`，之后 `gecko check` 会自动对比变化。

## 安装 / 更新

```bash
curl -fsSL https://github.com/visla-us/machine-gecko/releases/latest/download/install.sh | bash
```

- 已安装用户重新运行同一条命令即可覆盖更新：二进制原子替换，skill 重新解压并更新链接，已有基线保留
- 安装位置：二进制 `~/.local/bin/gecko`；skill 链接到 `~/.agents/skills/machine-gecko`（存在 `~/.claude` 时同时链接 `~/.claude/skills/machine-gecko`）
- 固定版本：`curl -fsSL https://raw.githubusercontent.com/visla-us/machine-gecko/v0.1.1/install.sh | bash`
- 卸载：`curl -fsSL https://github.com/visla-us/machine-gecko/releases/latest/download/install.sh | bash -s -- --uninstall`
- 开发或需要本地改代码：`git clone https://github.com/visla-us/machine-gecko.git && cd machine-gecko && ./install.sh`（要求与构建说明见 [CONTRIBUTING.md](CONTRIBUTING.md)）

## 使用

### 手动运行（推荐）

```bash
gecko check                  # 终端三段式报告
gecko check --json           # JSON（给 agent 或脚本）
gecko check --only listeners,processes --json   # 只跑指定检查项
sudo "$(command -v gecko)" check          # 在自己的终端运行，补齐全量检查（sudoers 等）
gecko baseline save          # 确认机器可信后保存关键文件基线；之后 check 自动对比
sudo "$(command -v gecko)" baseline save  # 包含 sudoers/shadow 等需要权限的文件
gecko --help
```

基线相关参数：`--baseline <路径>` 指定基线文件，`--no-baseline` 本次不对比。`sudo gecko baseline save` 保存的基线目录与文件仍归调用者所有（不会在 home 里留下 root 拥有的文件）；若基线存在但当前用户不可读，`checks[].note` 会写明「基线文件不可读」，不会静默跳过对比。

**需要 root 的检查**（`/etc/sudoers`、`/etc/shadow`、`sshd -T`、`lastb`、`ufw`、带权限的基线保存）有两种补全方式：

- 在自己的终端直接运行 `sudo "$(command -v gecko)" check` 或 `sudo "$(command -v gecko)" check --json`（推荐）
- 同一终端先 `sudo -v` 缓存凭据，再运行 `gecko check --sudo --json`（gecko 用 `sudo -n` 非交互执行）；不要在 agent 的工具里运行 `sudo` / `sudo -v`

拿不到权限时，相关检查仍会跑可读的部分，并在 `checks[].note` / `skipped` 里说明哪些内容没读到（不会静默当作正常）。

**基线对比**（`gecko baseline save`）：

- 对受监控的关键文件计算 SHA-256 与权限，保存到 `~/.local/state/gecko/baseline.json`（0600）
- 监控对象：`/etc/hosts`、`/etc/passwd`、`/etc/sudoers`、`/etc/ssh/sshd_config`、`~/.ssh/authorized_keys(_2)`，以及 `/etc/sudoers.d/*`、`/etc/ssh/sshd_config.d/*.conf`、`/etc/cron.d/*`；Linux 另有 `/etc/shadow`、`/etc/ld.so.preload`、`/etc/crontab`、`/etc/systemd/system/*.service`、`~/.config/systemd/user/*.service`
- 之后每次 `gecko check` 自动对比，输出 `system_integrity.baseline_changed` / `baseline_added` / `baseline_missing`；权限/认证类文件（sudoers、sshd_config、authorized_keys、passwd/shadow、cron、systemd unit）变化为 `high`，其余（如 `/etc/hosts`）为 `review`
- 保存时读不到的文件会记入 `unreadable`，不会在后续误报为「新增」；只在你自己确认当前状态可信后保存

### 在 agent 中

在 pi / opencode / Claude Code / Codex / Cursor 里直接问：

> 帮我检查一下这台电脑有没有安全问题

agent 会运行 `gecko check --json` 并按三段式给出报告：**检查项 Checklist → 系统核心说明 → 分析报告**。

**需要完整结果（sudo）时**：agent 会先出无 sudo 的报告，并提示你在另一个终端窗口运行：

```bash
dir="$(mktemp -d)"                     # 0700 私有目录（在 $TMPDIR）
out="$(mktemp "$dir/report.XXXXXXXX")" # 0600 随机文件名
sudo "$(command -v gecko)" check --json > "$out"
printf '报告路径：%s\n' "$out"
```

输入密码完成后，把命令输出的报告路径发给 agent。报告位于 `mktemp -d` 创建的 `0700` 私有目录（`$TMPDIR`），文件由 `mktemp` 创建为 `0600`，避免可预测的 `/tmp` 路径泄露或被覆盖；也不写入 `~/.local/state/gecko`（旧版本 `sudo gecko baseline save` 可能留下 root 拥有的目录）。agent 会校验主机、版本和采集时间后再基于提权结果重新分析，新报告中仍有 `skipped` / `note` 时必须继续说明。密码只在你自己的终端输入，不经过模型，也不会被 agent 工具超时打断。

**macOS 隐私授权（TCC）** 需要给运行 gecko 的终端或 agent 应用授予「完全磁盘访问权限」（系统设置 → 隐私与安全性 → 完全磁盘访问权限），然后重新运行检查；`sudo` 不能替代。

## 检查项

| 检查项 | 说明 | 备注 |
|---|---|---|
| persistence | 启动项、定时任务、SSH 公钥 | LaunchAgents/Daemons、cron、systemd、XDG autostart、at、periodic、LoginHook、BTM、authorized_keys |
| processes | 可疑进程与解释器脚本 | 临时/下载/隐藏目录、已删除、无签名缓存程序、编程助手免沙箱参数 |
| listeners | 对外监听端口与服务 | 非回环监听、文件服务暴露敏感目录、失效绑定；回环只计数 |
| privacy_grants | macOS 隐私授权（TCC） | 需要完全磁盘访问权限，否则 `skipped` |
| remote_access | 远程桌面与远程登录 | 远控程序/已安装应用/端口、sshd 暴露与配置、`~/.ssh` 权限 |
| accounts_login | 账号、权限与登录历史 | 本地用户、UID 0、管理员组、guest/自动登录、sudoers NOPASSWD、远程/失败登录 |
| system_integrity | 系统文件与基线完整性 | hosts 劫持、shell rc、world-writable、ld.so.preload、包校验、基线对比 |
| posture | 系统防护配置（加固建议） | SIP/FileVault/Gatekeeper/防火墙/XProtect 等，**不是 findings** |

每个检查项的 finding 类型、严重度、触发条件与证据字段见 [CHECKS.md](CHECKS.md)。

## JSON 输出

`gecko check --json` 输出 schema 1：`schema` / `tool` / `version` / `collected_at` / `host` / `core`（账号、远程访问、监听、持久化、完整性的正常态概览）/ `checks[]` / `posture[]` / `findings[]` / `stats`。完整示例与字段说明见 [CHECKS.md](CHECKS.md) 的「JSON 结构（schema 1）」。

## 怎么看结果

- `high`：需要立即处理；`review`：需要你确认是不是自己知道的工具/配置；`info`：清点信息，不是问题
- `skipped` / `note`：这项没查到或部分没读到，**不能当成没问题**
- `posture`：防护配置建议，不是入侵证据
- 报告里用户名、IP、主机名会部分打码（如 `al**`、`192.0.**.**`）；路径、端口、PID 不打码，便于核对和处理

## 安全与隐私

- 只读：不 kill 进程、不删文件、不改配置、不自动修复、不联网
- 唯一写文件操作是 `gecko baseline save`（基线文件 0600）
- 输出前脱敏（上限 400 字符）：PEM 私钥块、常见 token 格式（GitHub / OpenAI / Anthropic / Slack / AWS / Google / GitLab / npm / PyPI）、JWT、`Bearer` / `Basic` 头、URL 里的 `user:pass@` 与查询参数里的 token / key / signature、`KEY=value` 形式的凭据环境变量、`--token value` / `--password=value` 等参数；按已知格式匹配，不保证覆盖所有自定义格式
- 命令、路径、进程名、用户名等证据仍会进入 agent 的模型上下文；工具本身不读私钥、keychain、浏览器数据或环境变量值
- sudo 只由用户在自己的终端输入密码；agent 不执行 `sudo`，也拿不到密码
- 若机器已经被 root 完全控制，任何用户态检查结果都不可信

## 已知限制

- 无基线时只能检测部分篡改手法；关键文件内容被修改的检测依赖先保存基线
- 不覆盖出站连接、UDP 监听、浏览器扩展、自定义根证书、Windows、多机汇总
- 尚未在真实 Linux 主机上做发布级验证

## 更多

- [CHECKS.md](CHECKS.md)：当前检查项目录与 finding kind
- [CONTRIBUTING.md](CONTRIBUTING.md)：开发、构建、添加检查项、发布流程
- [skill/SKILL.md](skill/SKILL.md)：agent 解读规则与报告模板
