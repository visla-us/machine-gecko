# machine-gecko v0.1.0

本机安全异常只读检查工具（macOS 优先，Linux 支持）：单个 Go 二进制 + 一个 agent skill。

## 安装

```bash
# 从 Release 安装（仓库可访问时）
curl -fsSL https://raw.githubusercontent.com/visla-us/machine-gecko/v0.1.0/install.sh | bash

# 或克隆后本地安装
git clone https://github.com/visla-us/machine-gecko.git && cd machine-gecko && ./install.sh
```

默认安装二进制到 `~/.local/bin/gecko`，skill 链接到 `~/.agents/skills/machine-gecko`（存在 `~/.claude` 时同时链接 `~/.claude/skills/machine-gecko`）。

## 使用

```bash
gecko check              # 终端三段式输出：检查项 Checklist / 系统核心说明 / 分析报告
gecko check --json       # 给 agent 或脚本
sudo gecko check --json  # 补齐全量检查（sudoers 等）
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

工具不 kill 进程、不删文件、不改配置、不联网。需要 root 的只读检查在 `sudo gecko check` 或 `--sudo`（配合 `sudo -v`）下执行；缺权限时在 `checks[].note` / `skipped` 中如实说明。若机器已经被 root 完全控制，任何用户态检查结果都不可信。

## 已知限制

- 无基线时只能检测部分篡改手法（hosts 劫持、world-writable、shell rc 注入、包记录不一致等）；内容篡改检测依赖用户主动保存基线
- 不覆盖出站连接、UDP 监听、浏览器扩展、自定义根证书、Windows、多机汇总
- 尚未在真实 Linux 主机上做发布级验证（Linux 代码可编译，未作为本次发布重点）
