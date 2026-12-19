# 贡献与检查项维护指南

面向给 gecko 新增 / 维护检查项的团队成员。目标是让每个检查项**只读、可核对、低误报、跨平台可编译、有测试、有文档**。

## 项目结构速览

| 路径 | 作用 |
|---|---|
| `main.go` | CLI（`check` / `baseline save` / `--format` / `--json` / `--only` / `--sudo` / `--baseline` / `--timeout` / `--exit-zero`）、三章编号事实排版、TTY 实时 loading spinner 与色彩、退出码（0 / 2） |
| `term_unix.go` | `TIOCGWINSZ` 终端列宽检测（自适应分隔线宽度） |
| `internal/model/model.go` | JSON schema 2：`Report`、`Core`（11 块事实清点清单）、`Check`（含 `duration_ms`）、`CheckEvent`（流式）、`Summary`、`Finding`、`PostureItem` |
| `internal/check/check.go` | 采集项注册表（`checkIDs` / `checkDescriptions` / `checkRank`）、`runner`、`Options`（含 `OnStart` / `Emit`）、`Run`、`finding()`、排序 |
| `internal/check/exec.go` | 并发安全的命令策略：`configureExec` / `runCmd` / `cmdText` / `timedOutMark` / `timeoutNote` / `cmdFailure` |
| `internal/check/priv.go` | 提权只读工具：`runPriv`、`readFilePriv`、`appendNote` |
| `internal/check/path.go` | `suspiciousPath`：临时/下载/缓存/隐藏目录判定与开发者目录白名单 |
| `internal/check/resources*.go` | 资源与流量模块（负载、磁盘、聚合 Top 30 CPU/内存/macOS `nettop`/Linux `/proc/*/io`） |
| `internal/check/*_<os>.go` | 平台实现（`//go:build darwin` / `//go:build linux`） |
| `internal/check/*_test.go` | 单元测试（纯解析函数放通用文件里，平台函数用带 build tag 的测试文件） |
| `internal/execx/execx.go` | 命令执行：固定 `LC_ALL=C`、**默认不限时**、可选 `Options.Timeout`（超时返回 `ErrTimeout` 并保留已捕获输出）、慢命令回调 `OnSlow` |
| `internal/redact/` | 输出前凭据脱敏与截断（`finding()` 与 `SanitizeReport()` 全量覆盖） |
| `skill/SKILL.md` | Agent 两阶段工作流（全局普查 + 有护栏的定向只读深挖）与报告三段式模板 |
| `README.md` | 面向用户：安装、检查项表、判定规则、JSON、安全边界 |
| `CHECKS.md` | 当前检查项目录：每个检查项的 kind、严重度、触发条件、证据字段与权限 |
| `scripts/release.sh` | 产物构建（4 平台二进制 + skill 包 + `SHA256SUMS`） |

## 环境与构建

- Go 1.24.11+，**零第三方依赖**（`go.mod` 不引入外部模块），release 使用 `CGO_ENABLED=0` 构建
- 常用命令：

```bash
go build -o gecko .            # 本机构建
go vet ./...
go test ./...
GOOS=linux GOARCH=amd64 go build -o /tmp/gecko-linux .
```

## 数据流

```
loadProcesses() 等一次性采集
      │
      ▼
runPersistence / runProcesses / runListeners / ...  →  checkRun{findings, posture, note, status}
      │
      ▼
check.Run() 逐项执行：每完成一项就 Emit(CheckEvent)，同时汇总 core、checks[]、posture[]、findings[]、stats
      │
      ├── main.go > --format text   三章带编号事实清单 + 交互实时 loading + 底部汇总（默认，不做安全定性）
      ├── main.go > --format json   整份 schema 2 JSON（--json 别名）
      └── main.go > --format jsonl  每项一行 JSON + 汇总行
```

进度与慢命令提示写 stderr，结果写 stdout：机器可读格式的 stdout 保持干净。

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
go run . check --only <你的检查项> --format json
```

## 必须遵守的约束

- **只读、无网络**：不 kill 进程、不删文件、不改配置、不联网、不写状态文件（唯一例外是用户显式执行 `gecko baseline save`）。
- **命令必须通过 `runCmd` 或 `r.runPriv`**：禁止 `sh -c` 拼接字符串；解析系统命令输出时依赖 `LC_ALL=C`（`execx` 已设置）。**不要自己给命令加超时**：默认不限时是刻意设计（被杀掉的命令会造成看不见的覆盖降级），上限由调用方通过 `--timeout` 统一决定。
- **失败原因必须分类**：命令失败/超时/权限不足用 `cmdFailure(err, errOut)` 生成 note，禁止统一写成「不可用」；超时要保留已捕获的部分输出（`err != nil` 但 `out` 非空时继续解析）。`Run()` 会把 `--timeout` 杀掉的命令汇总成该检查项的 note。
- **默认运行必须零交互**：会弹系统授权框或等待输入的命令（如 `sfltool dumpbtm`）只能放进 root 档（`r.isRoot` / `r.priv`），普通用户下写成 note 覆盖缺口。
- **不读敏感内容**：不读私钥、keychain、浏览器数据、环境变量值；只读检查所需的最小文件集合/元数据。
- **权限如实上报**：能用 `r.readFilePriv(path, limit)` / `r.runPriv` 的优先用；拿不到权限就 `skipped` 或 `note`，绝不当作"正常"。
- **不要自己处理 sudo 密码**：只走 `r.runPriv`（`sudo -n`），凭据由用户 `sudo -v` 或 `sudo "$(command -v gecko)" check` 提供。
- **主目录用 `r.home`**：`sudo "$(command -v gecko)" check` 下 `resolveHome()` 会解析调用者的 `$HOME`，不要直接用 `os.UserHomeDir()`；基线默认路径也必须复用 `resolveHome()`，确保 sudo 保存与普通检查加载同一个文件。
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

## 事实清点（Core）

JSON schema 2 的 `model.Report.Core` 包含完整、脱敏的事实清点清单（`accounts` / `remote` / `listeners` / `outbound` / `persistence` / `processes` / `privacy` / `clipboard` / `apps` / `resources` / `integrity`）。凡是终端展示和 LLM 语义研判需要的事实（例如全部启动项、定时任务、非系统进程摘要、对外连接、剪贴板工具与历史文件元信息、应用签名、资源与流量 Top 30、TCC 客户端、hosts 自定义项），都应写进 `r.core` 并在 `internal/redact/report.go` 的 `SanitizeReport` 中做脱敏清理；不要只在命中固定规则时才保留数据。`findings[]` 则仅作为离线确定性规则命中的客观线索。

## 常见坑

- **macOS `ps -o comm=,pid=` 会截断路径**：必须像 `proc_darwin.go` 那样每个 `-o` 分开写；裸名字用 `lsof -d txt` 解析，解析不到就跳过，不要当"相对路径"报 `high`。
- **Linux `ss -ltnp` 非 root 看不到其他用户进程**：pid 为 0 的监听记为 `listeners.exposed_unknown_owner`（`review`），不要丢掉。
- **`sshd` 在 macOS 上由 launchd 按需监听**：不能只查 `sshd` 进程，要结合端口 22 与 `launchctl print-disabled system` 的 `com.openssh.sshd`。
- **`dpkg -V` 的 `?????????`** 是 dpkg 无法校验（无 md5 记录，如 `/boot` 文件），不是篡改；`c` 标记的是配置文件改动，通常只计数不报 finding。
- **`sudo` 在 Linux 会把 `HOME` 重置为 `/root`**：一律用 `r.home`。
- **`main.go` 的 `usageText` 是反引号原样字符串**：里面不能出现反引号字符。
- **macOS BTM**：`sfltool dumpbtm` 只在 root 档跑（普通用户可能弹系统授权框），解析在 `persist_darwin_extra.go`；`btmURLPath` 要把 `file://` URL 解码成路径。不要给它加回默认路径，也不要用超时去"解决"弹窗。
- **root 档别把检查变窄**：`crontab -l` 在 root 下只看得到 root 自己的 crontab（用 `userCrontabFiles()` 读所有用户）；`defaults read <域>` 不带绝对路径时读的是当前用户域（LoginHook 用 `loginwindowDomain` 绝对路径）；`SUDO_USER` 缺失时 `homeResolutionNote()` 必须在相关检查项写 note。
- **`baseline` 只跟踪固定关键文件 + 少量 glob**（见 `baseline.go` 的 `baselineTargets`）；新增跟踪目标时同步 `baselineSeverity` 与 README。

## 评审提交前检查清单

- [ ] `gofmt -l .` 无输出，`go vet ./...` / `go test ./...` 通过
- [ ] `GOOS=linux GOARCH=amd64 go vet ./...` 与构建通过（darwin/linux 两边都能编译）
- [ ] 新检查项在 `--only <id>` 下单独跑通，`--format json` 结构符合 schema
- [ ] 没有引入网络/写操作/shell 拼接/敏感信息读取
- [ ] 没有给命令加超时；失败路径用 `cmdFailure` 分类而不是写成「不可用」
- [ ] 默认路径零交互（不弹窗、不等待输入）；需要授权的命令只在 root 档
- [ ] 多条结果有合并与上限；缺权限走 `skipped` / `note`
- [ ] `CHECKS.md`、`README.md`、`skill/SKILL.md`（严重度与报告提示）、`RELEASE_NOTES.md` 已更新
- [ ] 新增/修改的判定函数有单元测试，测试不依赖宿主机状态

## JSON 输出与脱敏（实现位置）

- Schema 定义在 `internal/model/model.go`；完整字段与 kind 见 [CHECKS.md](CHECKS.md)
- `internal/redact` 在输出前清理凭据类字符串（token、JWT、`KEY=value`、`--token`、URL 凭据等，上限 400 字符）；`finding()` 构造时清理一次，`redact.SanitizeReport` 再对 `Host` / `Core` / `Checks` / `Posture` / `Findings` 全量清理一遍，新字段必须走同一出口
- 只读与隐私红线、误报标准见上文；新增检查不要读取私钥、keychain、浏览器数据、环境变量值

## 发布流程（维护者）

```bash
# 1. 更新版本号与文档
#    main.go: var version = "x.y.z"
#    install.sh: default_version="x.y.z"
#    scripts/release.sh: VERSION 默认值
#    README.md / CHECKS.md / RELEASE_NOTES.md
# 2. 构建并验证产物
VERSION=x.y.z ./scripts/release.sh
# 3. 提交并打 tag
git add -A && git commit -m "release: vx.y.z"
git tag vx.y.z
git push origin master --tags
# 4. 创建 Release（上传 dist/ 全部资产）
gh release create vx.y.z dist/gecko-* dist/machine-gecko-skill.tar.gz \
  dist/SHA256SUMS dist/install.sh dist/RELEASE_NOTES.md \
  --title "machine-gecko vx.y.z" --notes-file RELEASE_NOTES.md
```

- `dist/` 被 `.gitignore` 忽略：仓库只放源码，Release 页面托管二进制/skill 包/安装脚本
- `install.sh` 的 `DEFAULT_RELEASE_BASE` 指向 `https://github.com/visla-us/machine-gecko/releases/download`，远程安装自动拼接 `/v<version>`；`install.sh` 同时作为 Release 资产上传，`releases/latest/download/install.sh` 用于更新
- 覆盖升级：`install.sh` 原子替换二进制、重建 skill 目录并更新软链，`~/.local/state/gecko/baseline.json` 保留；修改安装逻辑后要用临时 `HOME` 连续安装两次验证
- 发布前检查：`git grep` 无个人用户名/内网 IP/内部工具名；`tar -tvzf dist/machine-gecko-skill.tar.gz` 属主为 `root root`（`release.sh` 已加 `--uid/--gid/--uname/--gname`）；4 个二进制 `strings` 无个人/公司信息
