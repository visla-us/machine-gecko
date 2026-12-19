# machine-gecko v0.2.1

本机安全事实只读采集工具（macOS 优先，Linux 支持）：单个 Go 二进制 + 一个 Agent Skill。

## 本版更新

- **新增 `clipboard` 采集项（剪贴板与历史存储，macOS / Linux）**：
  - 识别运行中与已安装的剪贴板工具，并明确区分**专用剪贴板管理器**（Maccy、Paste、PastePal、Pastebot、CopyClip、Clipy、CleanClip、Flycut、CopyQ、EcoPaste、Clipit、Parcellite、Diodon、GPaste、Klipper、Clipman、Greenclip 等）与**含剪贴板历史功能的效率启动器**（Raycast、Alfred、BetterTouchTool、Hammerspoon、PopClip、uTools）；
  - 仅通过 `os.Stat` 采集常见剪贴板历史存储文件的大小、权限位与修改时间（**绝不读取剪贴板正文或任何历史数据库内容**），文件权限过宽（`mode & 077 != 0`）时标记 `clipboard.history_loose_permissions`；
  - 检测非剪贴板管理器的后台剪贴板监听/轮询进程（`wl-paste --watch`、shell/脚本解释器循环调用 `pbpaste`/`xclip -o`/`xsel -o`/`NSPasteboard`/`pyperclip`、长驻剪贴板读取命令），标记 `clipboard.watcher_process`；
  - 终端三章报告新增 `📎 剪贴板与历史存储` 章节，JSON 保持 `schema: 2`（增量新增 `core.clipboard` 并接入全量凭据脱敏）；
  - 同步更新 [skill/SKILL.md](skill/SKILL.md)，指导 Agent 结合外连流量与代码签名研判剪贴板工具，并在阶段二定向核实护栏中显式禁止读取剪贴板内容或历史数据库内容。
- **安装脚本支持自定义 Skill 目录（`install.sh`）**：
  - 新增 `--skills-dir <dir>`（可重复传入多次，或用 `:` 分隔多个目录）与 `--no-skill` 参数，并扩展 `GECKO_SKILLS_DIR` 支持 `:` 分隔的多目录与 `~/` 展开；
  - 显式指定 `--skills-dir` 或 `GECKO_SKILLS_DIR` 时，**严格只链接到用户指定的目录**（不再额外写入 `~/.agents/skills` 或 `~/.claude/skills`）；未指定时保持原有默认行为；
  - `--uninstall` 同步支持 `--skills-dir` / `GECKO_SKILLS_DIR` 对称清理。

## 安装 / 更新

```bash
# 全新安装或覆盖更新
curl -fsSL https://github.com/visla-us/machine-gecko/releases/latest/download/install.sh | bash

# 或固定版本
curl -fsSL https://raw.githubusercontent.com/visla-us/machine-gecko/v0.2.1/install.sh | bash

# 或克隆后本地安装
git clone https://github.com/visla-us/machine-gecko.git && cd machine-gecko && ./install.sh
```

默认安装二进制到 `~/.local/bin/gecko`，skill 链接到 `~/.agents/skills/machine-gecko`（存在 `~/.claude` 时同时链接 `~/.claude/skills/machine-gecko`）；如需指定其他目录，可传 `--skills-dir <dir>`（支持重复传入或用 `:` 分隔，也支持 `GECKO_SKILLS_DIR`，或 `--no-skill` 仅装二进制）。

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
- 所有采集输出在离开二进制前经过 `internal/redact` 凭据脱敏与 400 字符截断；不读私钥、keychain、浏览器数据、剪贴板正文/历史库内容或环境变量值，SSH `authorized_keys` 仅采集元数据不含公钥体。
- sudo 密码只在用户自己的终端输入，不经过模型；macOS TCC（`privacy_grants`）需要给终端或 Agent 应用授予「完全磁盘访问权限」，sudo 不能替代。
- 若机器已经被 root 完全控制，任何用户态采集结果都不可信。
