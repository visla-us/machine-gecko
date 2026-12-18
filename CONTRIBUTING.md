# 贡献与检查项维护指南

面向给 gecko 新增 / 维护检查项的团队成员。目标是让每个检查项**只读、可核对、低误报、跨平台可编译、有测试、有文档**。

## 项目结构速览

| 路径 | 作用 |
|---|---|
| `main.go` | CLI（`check` / `baseline save` / `--json` / `--only` / `--sudo` / `--baseline`）与终端三段式输出、打码 |
| `internal/model/model.go` | JSON schema：`Report`、`Core`（系统核心说明）、`Check`、`Finding`、`PostureItem` |
| `internal/check/check.go` | 检查项注册表（`checkIDs` / `checkDescriptions` / `checkRank`）、`runner`、`Option`、`Run`、`finding()`、排序 |
| `internal/check/priv.go` | 提权只读工具：`runPriv`、`readFilePriv`、`appendNote` |
| `internal/check/path.go` | `suspiciousPath`：临时/下载/缓存/隐藏目录判定与开发者目录白名单 |
| `internal/check/*_<os>.go` | 平台实现（`//go:build darwin` / `//go:build linux`） |
| `internal/check/*_test.go` | 单元测试（纯解析函数放通用文件里，平台函数用带 build tag 的测试文件） |
| `internal/execx/execx.go` | 带超时、固定 `LC_ALL=C` 的命令执行 |
| `internal/redact/redact.go` | 输出前脱敏与截断（`finding()` 自动应用） |
| `skill/SKILL.md` | agent 解读 JSON、报告三段式模板、打码规则、常见判断提示 |
| `README.md` | 面向用户：安装、检查项表、判定规则、JSON、安全边界 |
| `CHECKS.md` | 当前检查项目录：每个检查项的 kind、严重度、触发条件、证据字段与权限 |
| `scripts/release.sh` | 产物构建（4 平台二进制 + skill 包 + `SHA256SUMS`） |

## 数据流

```
loadProcesses() 等一次性采集
      │
      ▼
runPersistence / runProcesses / runListeners / ...  →  checkRun{findings, posture, note, status}
      │
      ▼
check.Run() 汇总：core、checks[]、posture[]、findings[]、stats
      │
      ├── main.go > 终端三段式（Checklist / 系统核心说明 / 分析报告）
      └── --json  →  agent 按 SKILL.md 生成同样三段式报告
```

## 新增一个检查项

1. **确定 ID 与文案**：在 `internal/check/check.go` 的 `checkIDs` 加 ID（顺序即报告顺序），在 `checkDescriptions` 写一句中文说明，在 `checkRank` 加排序值；在 `Run()` 的 `switch id` 里接上新函数；更新 `main.go` usage 里的 `--only` 可选列表。
2. **实现 `runX(r *runner) checkRun`**：返回 `finding(...)` 列表；整项不可用时返回 `skipped("原因")`；部分内容因权限/工具缺失未读取时用 `appendNote(&res.note, "...")`，不要静默忽略。
3. **声明 finding kind**：格式 `<check>.<事件>`，例如 `listeners.exposed_file_server`。同类多条要合并/分组并设上限（参考 `runSuspiciousBinaries` 按可执行文件合并、`listeners` 上限 40）。
4. **证据**：放到 `evidence map[string]any`（如 `pid`、`path`、`cmdline`、`uptime`、`mode`），`finding()` 会自动脱敏并截断，不要在 title/detail 里硬编码敏感值。
5. **平台差异**：通用逻辑放通用文件；平台实现分别放 `*_darwin.go` / `*_linux.go`，并提供另一平台的 stub（参考 `macRemoteLoginEnabled`、`installedRemoteDesktopApps`、`signerOf`）。**不要引入 cgo 或第三方依赖**（`go.mod` 保持零依赖，Release 用 `CGO_ENABLED=0` 构建）。
6. **测试**：解析/判定函数写成纯函数便于测试（参考 `parseHosts`、`parseSSHDConfigText`、`parseDpkgVerify`、`evaluateLaunch`）；用 `t.TempDir()` 造夹具，不要在测试里扫描宿主机。
7. **更新文档**：`CHECKS.md`（当前检查项目录）、`README.md`（检查项表、判定规则摘要、`kind` 列表、必要时 JSON 示例）、`skill/SKILL.md`（严重度归类、常见判断提示）、`RELEASE_NOTES.md`；改了面向用户的行为时递增 `main.go` 的 `version`（发布脚本用 `VERSION` 注入）。
8. **本地验证**：

```bash
gofmt -l .
go vet ./...
go test ./...
GOOS=linux GOARCH=amd64 go vet ./...
GOOS=linux GOARCH=amd64 go build -o /tmp/gecko-linux .
go run . check --only <你的检查项> --json
```

## 必须遵守的约束

- **只读、无网络**：不 kill 进程、不删文件、不改配置、不联网、不写状态文件（唯一例外是用户显式执行 `gecko baseline save`）。
- **命令必须通过 `execx.Run` 或 `r.runPriv`**：带超时，禁止 `sh -c` 拼接字符串；解析系统命令输出时依赖 `LC_ALL=C`（`execx` 已设置）。
- **不读敏感内容**：不读私钥、keychain、浏览器数据、环境变量值；只读检查所需的最小文件集合/元数据。
- **权限如实上报**：能用 `r.readFilePriv(path, limit)` / `r.runPriv` 的优先用；拿不到权限就 `skipped` 或 `note`，绝不当作"正常"。
- **不要自己处理 sudo 密码**：只走 `r.runPriv`（`sudo -n`），凭据由用户 `sudo -v` 或 `sudo gecko check` 提供。
- **主目录用 `r.home`**：`sudo gecko check` 下 `resolveHome()` 会解析调用者的 `$HOME`，不要直接用 `os.UserHomeDir()`；基线默认路径也必须复用 `resolveHome()`，确保 sudo 保存与普通检查加载同一个文件。
- **sudo 相关测试**：`--sudo` 路径只做只读命令；不要引入交互式提示。

## 判定标准（严重度）

| 级别 | 含义 | 例子 |
|---|---|---|
| `high` | 需要立即关注：强异常或真实暴露面 | 文件服务暴露 `/tmp` / `~/.Trash`、非回环监听且进程不可信、从临时/隐藏目录或已删除文件运行的程序/脚本、可疑启动项/定时任务（解释器内联、`curl\|sh`、环境注入）、sshd 空密码、非 root UID 0、空密码账号、`/etc/ld.so.preload`、world-writable 关键文件、关键系统二进制与包记录不一致、认证/权限文件相对基线变化 |
| `review` | 需要用户确认 | 普通目录文件服务、失效/未知归属监听、编程助手免沙箱参数、远程桌面运行/监听、sshd 允许密码或 root 登录、`~/.ssh` 权限过宽、sudoers `NOPASSWD`、guest/自动登录、远程/失败登录记录、hosts 劫持、base64/alias 覆盖、普通包文件不一致、`/etc/hosts` 或缺失文件的基线变化 |
| `info` | 仅清点，不是问题 | 正常非回环监听、TCC 授权清单、带签名缓存运行时（Playwright 等）、普通 SSH 公钥、本地用户/管理员组、自定义 hosts、已安装远程桌面应用、仅密钥登录的 sshd |
| `posture` | 防护配置建议，**不产生 finding** | FileVault / 防火墙 / SIP / Gatekeeper / SELinux / AppArmor 等，写入 `res.posture` |

### 降噪原则

- **先问是不是攻击者会做的事**：开发机日常产物不要报 high。`go-build*` 产物忽略；缓存目录里带 `signed`/`adhoc` 签名的只进 `info`；无签名缓存程序才升 `high`。
- **路径判定统一走 `suspiciousPath`**：新增允许的开发者隐藏目录时改 `allowedHidden` 并加测试用例；不要在检查里私自写路径白名单。
- **同类合并 + 上限**：多进程/多条目按可执行文件、服务或路径合并成一条（参考 `evidence.pids`、`evidence.count`），并设置最大条数避免撑爆 agent 上下文。
- **每个 finding 说清"为什么可疑"**：`detail` 写判定原因，证据放 `evidence`，让用户和 agent 都能核对。
- **严重度宁低勿高**：拿不准时用 `review` 并在 `detail` 给出确认问题；只有明确的高风险暴露/执行/持久化才 `high`。
- **不要重复报同一事实**：同一件事只在一个检查项里产出 finding（例如 SSH 公钥在 `persistence`，`remote_access` 只引用数量）。

## 系统核心说明（Core）

报告第二部分来自 `model.Report.Core`（`accounts` / `remote` / `listeners` / `persistence` / `integrity`）。如果新检查产生的是**正常态也需要展示的系统事实**（例如某类账号、服务、端口的汇总），把它写进 `r.core` 对应结构，并在 `internal/check/check.go` 的 `newRunner` 里初始化切片（保证 JSON 输出 `[]` 而非 `null`）。如果只是 findings/计数，放 `r.stats` 或 `checks[]` 即可。

## 常见坑

- **macOS `ps -o comm=,pid=` 会截断路径**：必须像 `proc_darwin.go` 那样每个 `-o` 分开写；裸名字用 `lsof -d txt` 解析，解析不到就跳过，不要当"相对路径"报 `high`。
- **Linux `ss -ltnp` 非 root 看不到其他用户进程**：pid 为 0 的监听记为 `listeners.exposed_unknown_owner`（`review`），不要丢掉。
- **`sshd` 在 macOS 上由 launchd 按需监听**：不能只查 `sshd` 进程，要结合端口 22 与 `launchctl print-disabled system` 的 `com.openssh.sshd`。
- **`dpkg -V` 的 `?????????`** 是 dpkg 无法校验（无 md5 记录，如 `/boot` 文件），不是篡改；`c` 标记的是配置文件改动，通常只计数不报 finding。
- **`sudo` 在 Linux 会把 `HOME` 重置为 `/root`**：一律用 `r.home`。
- **`main.go` 的 `usageText` 是反引号原样字符串**：里面不能出现反引号字符。
- **macOS BTM**：`sfltool dumpbtm` 较慢（约 4 秒）且只调用一次，解析在 `persist_darwin_extra.go`；`btmURLPath` 要把 `file://` URL 解码成路径。
- **`baseline` 只跟踪固定关键文件 + 少量 glob**（见 `baseline.go` 的 `baselineTargets`）；新增跟踪目标时同步 `baselineSeverity` 与 README。

## 评审提交前检查清单

- [ ] `gofmt -l .` 无输出，`go vet ./...` / `go test ./...` 通过
- [ ] `GOOS=linux GOARCH=amd64 go vet ./...` 与构建通过（darwin/linux 两边都能编译）
- [ ] 新检查项在 `--only <id>` 下单独跑通，`--json` 结构符合 schema
- [ ] 没有引入网络/写操作/shell 拼接/敏感信息读取
- [ ] 多条结果有合并与上限；缺权限走 `skipped` / `note`
- [ ] `CHECKS.md`、`README.md`、`skill/SKILL.md`（严重度与报告提示）、`RELEASE_NOTES.md` 已更新
- [ ] 新增/修改的判定函数有单元测试，测试不依赖宿主机状态
