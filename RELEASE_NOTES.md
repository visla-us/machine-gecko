# machine-gecko v0.1.1

本机安全异常只读检查工具（macOS 优先，Linux 支持）：单个 Go 二进制 + 一个 agent skill。

## 本版更新

- **agent 中 sudo 检查的交互引导更完善**：agent 不再尝试执行 `sudo` / `sudo -v`，先运行无 sudo 的 `gecko check --json` 出报告；需要提权后的结果（sudoers、`sshd -T`、shadow、lastb、ufw 等）时，在报告末尾给出可直接复制的命令，由用户在**自己的终端**执行：

  ```bash
  dir="$(mktemp -d)"                     # 0700 私有目录（在 $TMPDIR），不依赖可能被 root 拥有的状态目录
  out="$(mktemp "$dir/report.XXXXXXXX")" # 0600 随机文件名
  sudo "$(command -v gecko)" check --json > "$out"
  printf '报告路径：%s\n' "$out"
  ```

  完成后用户把输出的报告路径发给 agent。报告位于 `mktemp -d` 创建的 `0700` 私有目录（`$TMPDIR`），文件由 `mktemp` 创建为 `0600`，不再使用可预测的 `/tmp` 文件，也不写入 `~/.local/state/gecko`（旧版本 `sudo gecko baseline save` 可能留下 root 拥有的目录）。agent 校验主机、版本和采集时间后，基于提权后的 JSON 重新分析，并继续报告剩余的 `skipped` / `note`。密码只经过用户终端，不进入模型，也不会被 agent shell 工具超时打断。
- `checks[].note` / `skipped` 文案同步改为“请在终端运行 `sudo \"$(command -v gecko)\" check --json` 获取提权后的结果”
- **基线归属与不可读提示**：`sudo gecko baseline save` 保存的基线目录与文件会 `chown` 回调用者，不再在 home 里留下 root 拥有的文件；基线存在但当前用户不可读时，`checks[].note` 会写明「基线文件不可读」，不再静默跳过基线对比
- **重装 / 升级覆盖**：重新运行远程安装命令会原子覆盖旧二进制、重新解压 skill 并更新链接，已有基线 `~/.local/state/gecko/baseline.json` 保留；脚本会显示检测到的旧版本与覆盖更新，并在 PATH 中还有旧 `gecko` 时提示优先命中路径
- macOS TCC（`privacy_grants`）仍需要给终端或 agent 应用授予「完全磁盘访问权限」，sudo 不能替代

## 安装 / 更新

```bash
# 全新安装或覆盖更新
curl -fsSL https://github.com/visla-us/machine-gecko/releases/latest/download/install.sh | bash

# 或固定版本
curl -fsSL https://raw.githubusercontent.com/visla-us/machine-gecko/v0.1.1/install.sh | bash

# 或克隆后本地安装
git clone https://github.com/visla-us/machine-gecko.git && cd machine-gecko && ./install.sh
```

默认安装二进制到 `~/.local/bin/gecko`，skill 链接到 `~/.agents/skills/machine-gecko`（存在 `~/.claude` 时同时链接 `~/.claude/skills/machine-gecko`）。

## 使用

```bash
gecko check              # 终端三段式输出：检查项 Checklist / 系统核心说明 / 分析报告
gecko check --json       # 给 agent 或脚本
sudo "$(command -v gecko)" check --json  # 在自己的终端运行，补齐全量检查（sudoers 等）
gecko baseline save      # 确认当前状态可信后保存关键文件基线
```

在 pi / opencode / Codex / Cursor 等 agent 中直接问「检查一下这台电脑有没有安全问题」即可触发 skill。

## 覆盖

- 检查项：`persistence`、`processes`、`listeners`、`privacy_grants`、`remote_access`、`accounts_login`、`system_integrity`、`posture`
- 输出三段式：检查项 Checklist → 系统核心说明（账号/远程/监听端口等，部分打码）→ 分析报告
- JSON schema 1：包含确定性 `core` 概览、`checks[]`（含 `description` / `high` / `review` / `info`）、`posture[]`、`findings[]`、`stats`
- 支持 `gecko baseline save` 关键文件内容/权限基线对比
- 只读、不联网、不自动修复；唯一写文件操作是 `baseline save`；输出前脱敏

## 安全边界

工具不 kill 进程、不删文件、不改配置、不联网。需要 root 的只读检查在用户自己的终端以 `sudo "$(command -v gecko)" check` 或 `--sudo`（同一终端 `sudo -v` 后）执行；缺权限时在 `checks[].note` / `skipped` 中如实说明。若机器已经被 root 完全控制，任何用户态检查结果都不可信。

## 已知限制

- 无基线时只能检测部分篡改手法（hosts 劫持、world-writable、shell rc 注入、包记录不一致等）；内容篡改检测依赖用户主动保存基线
- 不覆盖出站连接、UDP 监听、浏览器扩展、自定义根证书、Windows、多机汇总
- 尚未在真实 Linux 主机上做发布级验证（Linux 代码可编译，未作为本次发布重点）
