# gecko

本机安全事实只读采集工具（macOS / Linux）：**单个零依赖 Go 二进制 + Agent Skill**。

仓库：https://github.com/visla-us/machine-gecko

![gecko demo](docs/demo.gif)

## 干什么用

**全局雷达 + 定向调查员**两阶段协作：

- **独立跑 `gecko check`**：20～40 秒只读采集 10 大安全维度，终端按三章展示实时进度、全量事实清单与客观特征标记，**不下“安全/正常”的草率结论**。
- **配合 Agent 用**：gecko 负责快速、确定、脱敏的全局普查（JSON schema 2）；Agent 负责通读清单做语义研判，并在只读与隐私护栏内针对具体疑点自主定向深挖，输出分析报告。

## Quick Start

```bash
# 1. 安装（重复运行即无损覆盖更新）
curl -fsSL https://github.com/visla-us/machine-gecko/releases/latest/download/install.sh | bash

# 2. 终端直接巡检（实时 loading + 三章事实清单）
gecko check

# 3. 输出 schema 2 完整 JSON（--json 是 --format json 别名）
gecko check --json
```

**在 Agent 中使用**：安装脚本默认链接 Skill 到 `~/.agents/skills/machine-gecko`（存在 `~/.claude` 时同步链接 `~/.claude/skills/machine-gecko`），也可用 `--skills-dir` 指定自定义目录。在 pi / opencode / Claude Code / Codex / Cursor 里直接问：

> 帮我检查一下这台电脑有没有安全问题

![gecko in pi agent](docs/demo-agent.gif)

## 采集什么（10 大维度）

| 模块 | 采集内容 |
|---|---|
| `persistence` | 启动项（LaunchAgents/Daemons 真验签）、cron、systemd、XDG、at、LoginHook、BTM（root 档）、目标脚本内容穿透、SSH 公钥元数据 |
| `processes` | 非系统第三方进程去重清单（含父进程与并发真验签）、可疑路径/已删除程序、解释器脚本、Agent 免沙箱参数 |
| `listeners` | 非回环 TCP 监听（含文件服务目录与失效绑定）、按进程聚合的非回环已建立外连 |
| `privacy_grants` | macOS TCC 敏感隐私授权客户端（需给终端授予完全磁盘访问权限） |
| `clipboard` | 剪贴板管理工具与效率启动器、本地历史文件元信息（仅大小/权限/时间，不读内容）、后台剪贴板监听/轮询进程 |
| `remote_access` | 远控运行与已安装应用、sshd 生效配置、`~/.ssh` 权限与 `ProxyCommand`/`LocalCommand` |
| `accounts_login` | 本地用户、UID 0、空密码、管理员组、来宾/自动登录、sudoers NOPASSWD（root 档）、远程/失败登录 |
| `system_integrity` | hosts、shell rc、系统代理、自定义根证书、系统扩展/描述文件、已安装应用并发真验签、包校验、基线对比 |
| `resources` | 系统负载、磁盘使用率，按程序聚合的 Top 30 累计 CPU、内存、进程网络流量（macOS）/ 磁盘 I/O（Linux） |
| `posture` | SIP / FileVault / Gatekeeper / 防火墙 / XProtect / SELinux / AppArmor（仅防护状态参考） |

## 常用用法

```bash
gecko check --only persistence,resources   # 只跑指定模块
gecko check --format jsonl                 # 流式逐项 JSON 输出
gecko check --timeout 30s                  # 默认不限时；显式设置单命令超时
gecko baseline save                        # 确认机器可信后保存关键文件基线（自动对比变化）
```

**补全 root 档数据**（`sudoers`、`/etc/shadow`、`sshd -T`、`lastb`、`ufw`、macOS BTM 默认安静跳过）：

```bash
# 终端直接看
sudo "$(command -v gecko)" check

# 或生成私有文件交给 Agent 重新分析（密码不经过模型）
dir="$(mktemp -d)"                     # 0700 私有目录（在 $TMPDIR）
out="$(mktemp "$dir/report.XXXXXXXX")" # 0600 随机文件名
sudo "$(command -v gecko)" check --json > "$out"
printf '报告路径：%s\n' "$out"
```

- **退出码**：`0` 采集完成（不代表安全）；`2` 参数错误或全部采集失败。
- **macOS TCC**：需在「系统设置 → 隐私与安全性 → 完全磁盘访问权限」授权终端，`sudo` 不能替代。
- **指定 Skill 目录 / 卸载 / 本地安装**：
  - 指定目录（可重复传多个或用 `:` 分隔，仅链接到指定目录）：`curl -fsSL https://github.com/visla-us/machine-gecko/releases/latest/download/install.sh | bash -s -- --skills-dir ~/.codex/skills --skills-dir ~/.cursor/skills`（也可通过环境变量 `GECKO_SKILLS_DIR`，或 `--no-skill` 仅装二进制）。
  - 卸载 / 本地安装：`curl -fsSL https://github.com/visla-us/machine-gecko/releases/latest/download/install.sh | bash -s -- --uninstall`（自定义目录卸载时附带相同 `--skills-dir`）；或克隆仓库运行 `./install.sh`。

## 安全边界

- **只读、不联网、不自动修复**：唯一写文件操作是显式 `gecko baseline save`（权限 `0600`）。
- **凭据强制脱敏，事实如实展示**：Token、私钥、JWT、密码等输出前自动脱敏截断；用户名、IP、路径、端口、签名均保留原值便于核对。
- **不碰隐私红线**：不读私钥、Keychain、浏览器数据、剪贴板正文/历史库内容或环境变量；`authorized_keys` 不输出公钥体。
- **已知限制**：不覆盖 UDP、浏览器扩展、Windows；尚未在真实 Linux 主机做发布级端到端验证。

## 更多

- [CHECKS.md](CHECKS.md) — 10 大采集项明细、finding kind 与 schema 2 JSON 示例
- [skill/SKILL.md](skill/SKILL.md) — Agent 两阶段研判与定向只读深挖规则
- [RELEASE_NOTES.md](RELEASE_NOTES.md) — v0.2.1 更新说明
- [CONTRIBUTING.md](CONTRIBUTING.md) — 开发、构建与发布流程
