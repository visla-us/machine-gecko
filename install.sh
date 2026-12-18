#!/usr/bin/env bash
# 安装 gecko（本地安全检查二进制）及其 agent skill。
#
# 模式：
#   local   在仓库检出目录内运行 ./install.sh：有 Go 时本地构建，否则使用
#           dist/gecko-<os>-<arch>，并把 skill 目录原地软链到 agent 目录。
#   remote  通过 `curl -fsSL <release>/install.sh | bash` 运行：从 release 地址
#           下载 gecko-<os>-<arch> 与 machine-gecko-skill.tar.gz，校验
#           SHA256SUMS 后安装到 ~/.local/bin 与 ~/.local/share/machine-gecko。
#
# 环境变量：
#   GECKO_BIN_DIR       二进制目录（默认 $HOME/.local/bin）
#   KABI_BIN_DIR        兼容旧约定，作为 GECKO_BIN_DIR 的候选
#   GECKO_SKILLS_DIR    agent skills 目录（默认 $HOME/.agents/skills）
#   GECKO_VERSION       remote 模式的版本（默认 0.2.0）
#   GECKO_RELEASE_BASE  release 资源目录（覆盖内置默认值），例如
#                       https://host/org/machine-gecko/releases/download/v0.2.0
#
# 用法：
#   install.sh [--uninstall]
#   install.sh --help
if [ -z "${BASH_VERSION:-}" ]; then
  echo "install: 请使用 bash 运行此脚本（curl ... | bash）" >&2
  exit 2
fi
set -euo pipefail

name="gecko"
skill_name="machine-gecko"
default_version="0.2.0"
# 维护者：发布前把这里设为 release 下载前缀，例如
#   https://github.com/<org>/machine-gecko/releases/download
#（也可在安装时用 GECKO_RELEASE_BASE 覆盖；脚本会自动补上 /v<version>）
DEFAULT_RELEASE_BASE="${GECKO_DEFAULT_RELEASE_BASE:-https://github.com/visla-us/machine-gecko/releases/download}"

bin_dir="${GECKO_BIN_DIR:-${KABI_BIN_DIR:-$HOME/.local/bin}}"
skills_dir="${GECKO_SKILLS_DIR:-$HOME/.agents/skills}"
share_dir="${GECKO_SHARE_DIR:-$HOME/.local/share/machine-gecko}"

step() { printf '==> %s\n' "$*"; }
info() { printf '    %s\n' "$*"; }

usage() {
  sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'
}

uninstall=0
case "${1:-}" in
  "") ;;
  --uninstall) uninstall=1 ;;
  -h|--help) usage; exit 0 ;;
  *) echo "install: 未知参数: $1" >&2; exit 2 ;;
esac

script_dir=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi
local_mode=0
if [ -n "$script_dir" ] && [ -f "$script_dir/go.mod" ] && [ -f "$script_dir/skill/SKILL.md" ]; then
  local_mode=1
fi

detect_platform() {
  local os arch
  os="$(uname -s)"
  case "$os" in
    Darwin) os="darwin" ;;
    Linux) os="linux" ;;
    *) echo "install: 不支持的系统: $os" >&2; exit 1 ;;
  esac
  arch="$(uname -m)"
  case "$arch" in
    arm64|aarch64) arch="arm64" ;;
    x86_64|amd64) arch="amd64" ;;
    *) echo "install: 不支持的架构: $arch" >&2; exit 1 ;;
  esac
  asset="$name-$os-$arch"
}

link_skill() {
  local target="$1" link="$skills_dir/$skill_name"
  if [ -e "$link" ] && [ ! -L "$link" ]; then
    echo "install: $link 已存在且不是软链接，跳过 skill 链接" >&2
    return 1
  fi
  mkdir -p "$skills_dir"
  ln -sfn "$target" "$link"
  step "链接 skill: $link -> $target"
  if [ -d "$HOME/.claude" ]; then
    local clink="$HOME/.claude/skills/$skill_name"
    if [ -e "$clink" ] && [ ! -L "$clink" ]; then
      echo "install: $clink 已存在且不是软链接，跳过 Claude skill 链接" >&2
    else
      mkdir -p "$HOME/.claude/skills"
      ln -sfn "$target" "$clink"
      step "链接 skill: $clink -> $target"
    fi
  fi
}

unlink_skill() {
  local link="$skills_dir/$skill_name"
  if [ -L "$link" ]; then
    rm -f "$link"
    step "移除 $link"
  fi
  if [ -d "$HOME/.claude" ]; then
    local clink="$HOME/.claude/skills/$skill_name"
    if [ -L "$clink" ]; then
      rm -f "$clink"
      step "移除 $clink"
    fi
  fi
}

if [ "$uninstall" -eq 1 ]; then
  if [ -e "$bin_dir/$name" ] || [ -L "$bin_dir/$name" ]; then
    rm -f "$bin_dir/$name"
    step "移除 $bin_dir/$name"
  fi
  unlink_skill
  if [ -d "$share_dir" ]; then
    rm -rf "$share_dir"
    step "移除 $share_dir"
  fi
  echo "卸载完成。"
  exit 0
fi

verify_sums() {
  local dir="$1" list="$1/wanted.sum"
  shift
  : > "$list"
  local f
  for f in "$@"; do
    count="$(awk -v f="$f" '$2 == f {n++} END {print n+0}' "$dir/SHA256SUMS")"
    if [ "$count" -ne 1 ]; then
      echo "install: $f 必须有且只有一条 SHA256 记录（实际 $count 条）" >&2
      return 1
    fi
    awk -v f="$f" '$2 == f {print}' "$dir/SHA256SUMS" >> "$list"
  done
  if [ ! -s "$list" ]; then
    echo "install: 缺少所请求文件的 SHA256 记录" >&2
    return 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$dir" && sha256sum -c wanted.sum)
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$dir" && shasum -a 256 -c wanted.sum)
  else
    echo "install: 找不到 sha256sum/shasum，无法校验 release 文件" >&2
    return 1
  fi
}

detect_platform

existing_version=""
if [ -x "$bin_dir/$name" ]; then
  existing_version="$("$bin_dir/$name" --version 2>/dev/null || true)"
fi

if [ "$local_mode" -eq 0 ]; then
  # Remote mode: fetch a published release.
  version="${GECKO_VERSION:-$default_version}"
  base="${GECKO_RELEASE_BASE:-}"
  if [ -z "$base" ] && [ -n "$DEFAULT_RELEASE_BASE" ]; then
    base="${DEFAULT_RELEASE_BASE%/}/v$version"
  fi
  if [ -z "$base" ]; then
    echo "install: 当前不在仓库目录中运行，需要设置 GECKO_RELEASE_BASE 指向 release 下载目录（例如 https://host/org/machine-gecko/releases/download/v${version}）" >&2
    exit 1
  fi
  command -v curl >/dev/null 2>&1 || { echo "install: 找不到 curl" >&2; exit 1; }

  step "远程安装 gecko v${version}（${asset}）"
  info "来源: $base"
  tmp="$(mktemp -d)"
  cleanup() { rm -rf "$tmp"; }
  trap cleanup EXIT

  step "下载 $asset"
  curl -fsSL "$base/$asset" -o "$tmp/$asset"
  step "下载 machine-gecko-skill.tar.gz"
  curl -fsSL "$base/machine-gecko-skill.tar.gz" -o "$tmp/machine-gecko-skill.tar.gz"
  step "下载 SHA256SUMS"
  curl -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"

  step "核验 SHA-256"
  verify_sums "$tmp" "$asset" machine-gecko-skill.tar.gz

  step "安装二进制到 $bin_dir/$name"
  if [ -n "$existing_version" ]; then
    info "检测到已有安装：${existing_version}，将覆盖更新（保留已有基线）"
  fi
  mkdir -p "$bin_dir"
  install -m 0755 "$tmp/$asset" "$bin_dir/.$name.new.$$"
  mv -f "$bin_dir/.$name.new.$$" "$bin_dir/$name"

  step "解压 skill 到 $share_dir"
  rm -rf "$share_dir"
  mkdir -p "$share_dir"
  tar -xzf "$tmp/machine-gecko-skill.tar.gz" -C "$share_dir"

  link_skill "$share_dir/skill"
else
  # Local mode: build from source (or use dist/ prebuilt binary).
  if command -v go >/dev/null 2>&1; then
    step "本地模式：用 Go 构建 $name"
  elif [ -f "$script_dir/dist/$asset" ]; then
    step "本地模式：使用预编译包 dist/$asset"
  else
    echo "install: 找不到 go，也没有预编译包 $script_dir/dist/${asset}；请安装 Go 1.24+ 或使用 release 安装方式" >&2
    exit 1
  fi

  step "安装二进制到 $bin_dir/$name"
  if [ -n "$existing_version" ]; then
    info "检测到已有安装：${existing_version}，将覆盖更新（保留已有基线）"
  fi
  mkdir -p "$bin_dir"
  tmp="$bin_dir/.$name.new.$$"
  cleanup() { rm -f "$tmp"; }
  trap cleanup EXIT
  if command -v go >/dev/null 2>&1; then
    ( cd "$script_dir" && go build -trimpath -o "$tmp" . )
  else
    install -m 0755 "$script_dir/dist/$asset" "$tmp"
  fi
  mv -f "$tmp" "$bin_dir/$name"
  trap - EXIT

  link_skill "$script_dir/skill"
fi

step "验证安装"
"$bin_dir/$name" --version

echo
echo "安装完成：$bin_dir/$name"
case ":$PATH:" in
  *":$bin_dir:"*)
    resolved="$(command -v "$name" 2>/dev/null || true)"
    if [ -n "$resolved" ] && [ "$resolved" != "$bin_dir/$name" ]; then
      echo "提示：PATH 中优先命中 ${resolved}，而不是新安装的 $bin_dir/${name}；请调整 PATH 或移除旧版本" >&2
    fi
    ;;
  *)
    echo "提示：$bin_dir 不在 PATH 中，请加入 PATH 后即可在任意目录运行 gecko" >&2
    ;;
esac
