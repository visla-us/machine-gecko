# machine-gecko v0.2.0

本机安全事实只读采集工具（macOS 优先，Linux 支持）：单个 Go 二进制 + 一个 Agent Skill。

## 本版更新

- **定位收口与 JSON schema 2**：明确「二进制负责只读采集、脱敏与基础客观特征标记；深度研判交给 Agent / LLM」。不再因为未命中固定规则就把启动项、定时任务、第三方进程等事实丢弃。
- **全量事实清点清单（`core`）**：
  - **启动项与定时任务（`core.persistence.items`）**：完整保留 LaunchAgents / LaunchDaemons（macOS 真验签 `codesign -dv` + `--verify --strict`）、cron、LoginHook、异常 periodic、root 档非系统 BTM、Linux systemd / XDG autostart / `at`，穿透扫描目标文本脚本的关键外链/危险命令（`script_hits`），以及 `authorized_keys` 元数据（类型、注释、选项，不含密钥体）。
  - **非系统第三方进程摘要（`core.processes`）**：折叠 OS 原生系统路径进程，按可执行文件聚合去重，附带父进程链路（`parent`）及 macOS 并发真验签状态与签发者。
  - **对外已建立 TCP 连接（`core.outbound`）**：按进程聚合非回环 `ESTABLISHED` 连接与远端地址样本（含父进程链路），并对可疑路径进程外连与 shell 直连外网打客观特征标记。
  - **扩展面与已安装应用验签（`core.apps` / `core.integrity`）**：macOS 采集系统扩展（`systemextensionsctl`）、配置描述文件（`profiles`）及 `/Applications` + `~/Applications` 并发真验签清单，自动标记签名无效（`invalid`）或无签名应用。
  - **资源与流量 Top 30（`core.resources`）**：新增 `resources` 采集项，输出整机负载、磁盘使用率，以及按程序聚合后的 Top 30 累计 CPU / 内存占用 / macOS 进程累计网络上传下载流量（`nettop`）/ Linux 进程磁盘 I/O 与网卡流量（终端展示 Top 15，JSON 保留完整 Top 30）。
  - **明细与信任配置直出**：补齐 `core.privacy`（TCC 授权客户端）、`core.remote.sshd_config` 与 `~/.ssh/config` `ProxyCommand`/`LocalCommand`、`core.accounts`（sudoers NOPASSWD 规则与登录样本）、`core.integrity`（`/etc/hosts` 自定义与敏感域名、shell rc 命中行、系统网络代理、自定义受信任根证书、基线变化数），且全部新增字段均经过统一凭据脱敏。
- **终端模式升级为三章带编号事实仪表盘（不做安全定性）**：
  - 结构重构为 **「一、采集进度」**（极简进度与扫描量 + 交互终端实时 loading spinner，慢命令融入同行提示）→ **「二、采集事实清单」**（`2.1`～`2.10` 连续编号，自适应终端宽度分隔线与 TTY 色彩，不再对本机用户名、管理员组、主机名与 IP 做默认遮挡）→ **「三、特征标记与采集汇总」**（客观特征标记、防护配置与未覆盖项集中收口在底部，跑完无需翻回顶部）；
  - 去掉「正常 / 未发现需要关注的问题」这类终端评测结论；采集完成统一返回退出码 `0`，参数错误或所有采集项均未能完成返回 `2`（保留 `--exit-zero` 兼容参数）。
- **Agent Skill 升级为「全局雷达 + 定向调查员」两阶段模型**：[skill/SKILL.md](skill/SKILL.md) 要求 Agent 第一阶段以 `gecko check --format json` 完成全局普查，第二阶段结合本地线索与全量 `core` 清点做语义研判，并**允许在严格只读与隐私护栏内针对具体疑点自主定向深挖**（核查可疑脚本/被改文件、文件元数据、陌生外连归属等），将疑点排除误报或实锤后再输出报告。
- **命令超时策略与零交互收口**：
  - 默认不给外部命令设超时，长耗时命令在 stderr 持续提示「仍在运行」；需要上限时显式使用 `--timeout <dur>`，超时保留已捕获输出并如实记入覆盖缺口；
  - 支持 `--format jsonl` 流式输出；
  - macOS BTM（`sfltool dumpbtm`）改为仅在 root 档运行，保证默认运行零系统弹窗交互。

## 安装 / 更新

```bash
# 全新安装或覆盖更新
curl -fsSL https://github.com/visla-us/machine-gecko/releases/latest/download/install.sh | bash

# 或固定版本
curl -fsSL https://raw.githubusercontent.com/visla-us/machine-gecko/v0.2.0/install.sh | bash

# 或克隆后本地安装
git clone https://github.com/visla-us/machine-gecko.git && cd machine-gecko && ./install.sh
```

默认安装二进制到 `~/.local/bin/gecko`，skill 链接到 `~/.agents/skills/machine-gecko`（存在 `~/.claude` 时同时链接 `~/.claude/skills/machine-gecko`）。

## 使用

```bash
gecko check                  # 终端事实清单展示（不评测）
gecko check --format json    # 整份 schema 2 JSON，供 Agent / LLM 深入分析（--json 别名）
gecko check --format jsonl   # 流式逐项 JSON 输出
gecko baseline save          # 确认当前状态可信后保存关键文件基线
```

需要 root 的项（`sudoers`、`sshd -T`、`/etc/shadow`、`lastb`、`ufw`、macOS BTM）可在自己的终端运行并把报告路径发给 Agent：

```bash
dir="$(mktemp -d)"                     # 0700 私有目录（在 $TMPDIR）
out="$(mktemp "$dir/report.XXXXXXXX")" # 0600 随机文件名
sudo "$(command -v gecko)" check --json > "$out"
printf '报告路径：%s\n' "$out"
```

在 pi / opencode / Claude Code / Codex / Cursor 等 Agent 中直接问「帮我检查一下这台电脑有没有安全问题」即可触发 skill。

## 安全边界

- 只读、不联网、不自动修复；唯一写文件操作是 `gecko baseline save`（权限 0600）。
- 所有采集输出在离开二进制前经过 `internal/redact` 凭据脱敏与 400 字符截断；不读私钥、keychain、浏览器数据或环境变量值，SSH `authorized_keys` 仅采集元数据不含公钥体。
- sudo 密码只在用户自己的终端输入，不经过模型；macOS TCC（`privacy_grants`）需要给终端或 Agent 应用授予「完全磁盘访问权限」，sudo 不能替代。
- 若机器已经被 root 完全控制，任何用户态采集结果都不可信。
