#!/usr/bin/env bash
# ============================================================================
# pack_kernel_headers.sh
#   在 Linux（有内核 headers 的机器）上打包可移植的 kernel headers，
#   生成 zip（或 tar.gz），在别的机器/容器里直接作为 kbuild 的 KPATH 使用。
#
# 支持的三种 headers 形态：
#   1. Ubuntu/Debian 5.x+：linux-headers-<ver>-generic 用相对 symlink 指向
#      linux-headers-<ver>（common）。普通 zip -r 会跟随 symlink、丢链接，
#      超过 4GB 还会错位，解压后头文件内容错乱（#NO_APP / 二进制）。
#      本脚本用 zip -r -y -fz 保留 symlink 并启用 zip64。
#   2. 老 Debian（如 4.9.0-8-amd64）：build/Makefile 是个 stub，里面硬编码
#        MAKEARGS := -C /usr/src/linux-headers-4.9.0-8-common O=/usr/src/...
#      拷到别的路径就找不到 common。本脚本会把它改写成相对路径，使其可搬迁。
#   3. RHEL/CentOS 自包含树（/usr/src/kernels/<ver>）：直接整棵拷。
#
# 用法（root 或有读权限的用户）：
#   sudo ./pack_kernel_headers.sh
#   sudo ./pack_kernel_headers.sh -V 5.15.0-181-generic
#   sudo ./pack_kernel_headers.sh -V 4.9.0-8-amd64 \
#        -s /root/code/code/linux/kernel/4.9.0-8-amd64
#   sudo ./pack_kernel_headers.sh -V 6.2.0-39-generic -o /tmp/kernel.zip
#   sudo ./pack_kernel_headers.sh --format both --verify-build
#
# 参数：
#   -V|--version VER   内核版本，默认 uname -r
#   -s|--srcdir DIR    头文件所在目录，默认 /usr/src
#                      可以是 /usr/src；<ver> 目录本身；或含 build/、source/ 的目录
#   -o|--out FILE      输出文件，默认 ./linux-headers-<ver>.zip
#   -f|--format F      zip | tar | both，默认 zip
#   --download         本地找不到时用 apt-get download 自动拉取
#   --verify-build     解压后跑 make kernelrelease 验证路径改写是否生效
#   --keep             保留临时目录
#   -h|--help
#
# 解压后的结构：
#   <ver>/
#     build -> headers/linux-headers-<ver>-generic     (形态 1/3)
#     build -> headers/linux-headers-<ver>-<arch>       (形态 2)
#     headers/linux-headers-<ver>(-common)
#     headers/linux-headers-<ver>-generic
# ============================================================================
set -u

VERSION=""
SRCDIR="/usr/src"
OUT=""
FORMAT="zip"
DO_DOWNLOAD=0
VERIFY_BUILD=0
KEEP=0
WORK=""
STAGE=""

usage() { sed -n '2,50p' "$0"; }

log()  { printf '[pack] %s\n' "$*"; }
warn() { printf '[pack][WARN] %s\n' "$*" >&2; }
die()  { printf '[pack][ERROR] %s\n' "$*" >&2; exit 1; }

cleanup() {
    if [ "$KEEP" -eq 1 ] && [ -n "$WORK" ] && [ -d "$WORK" ]; then
        log "临时目录保留: $WORK"
    elif [ -n "$WORK" ] && [ -d "$WORK" ]; then
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT INT TERM HUP

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            -V|--version) VERSION="$2"; shift 2;;
            -s|--srcdir)  SRCDIR="$2"; shift 2;;
            -o|--out)     OUT="$2"; shift 2;;
            -f|--format)  FORMAT="$2"; shift 2;;
            --download)   DO_DOWNLOAD=1; shift;;
            --verify-build) VERIFY_BUILD=1; shift;;
            --keep)       KEEP=1; shift;;
            -h|--help)    usage; exit 0;;
            *) echo "unknown arg: $1" >&2; usage; exit 2;;
        esac
    done
    case "$FORMAT" in zip|tar|both) ;; *) echo "--format 只能是 zip|tar|both" >&2; exit 2;; esac
    [ -n "$VERSION" ] || VERSION="$(uname -r)"
    [ -n "$VERSION" ] || die "无法确定内核版本，请用 -V 指定"
}

need_cmd() { command -v "$1" >/dev/null 2>&1 || die "缺少命令: $1"; }

# ---------------------------------------------------------------------------
# 定位 headers
# ---------------------------------------------------------------------------
stub_info() {
    # 从 stub Makefile 里提取 common 目录和 arch 输出目录，输出 "common|arch"
    local mf="$1" c="" a=""
    [ -f "$mf" ] || { echo "|"; return; }
    c="$(sed -n 's/.*-C[[:space:]]*\(\/usr\/src\/[^[:space:]]*\).*/\1/p' "$mf" | head -n1)"
    a="$(sed -n 's/.*[[:space:]]O=\(\/usr\/src\/[^[:space:]]*\).*/\1/p' "$mf" | head -n1)"
    if [ -z "$c" ]; then
        c="$(sed -n 's|^[[:space:]]*include[[:space:]]*\(/usr/src/[^[:space:]]*\).*|\1|p' "$mf" | head -n1)"
    fi
    [ -n "$a" ] || a="$c"
    printf '%s|%s\n' "$c" "$a"
}

is_stub_makefile() {
    [ -f "$1" ] && grep -q '/usr/src/linux-headers-' "$1" 2>/dev/null
}

# 由版本号推导可能的 common 包名（Ubuntu: 去掉 -generic；Debian: 去掉 -<arch> 再加 -common）
common_candidates() {
    local v="$1" base="$v"
    case "$v" in
        *-generic) base="${v%-generic}" ;;
    esac
    case "$base" in
        *-amd64|*-arm64|*-i386|*-armhf|*-ppc64el|*-s390x|*-riscv64) base="${base%-*}" ;;
    esac
    printf '%s\n' "linux-headers-$v" "linux-headers-$base" "linux-headers-$base-common"
}

# 在 dir 下找与 generic 配对的 common 目录
pick_generic() {
    local dir="$1" v="$2" cand
    for cand in "$dir/linux-headers-$v-generic" "$dir/linux-headers-$v"; do
        if [ -d "$cand" ] && [ -f "$cand/Makefile" ]; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    return 1
}

find_common_beside() {
    local dir="$1" v="$2" g="$3" name cand
    while IFS= read -r name; do
        cand="$dir/$name"
        [ -d "$cand" ] || continue
        [ "$(readlink -f "$cand")" = "$(readlink -f "$g")" ] && continue
        [ -f "$cand/Makefile" ] || [ -d "$cand/include" ] || continue
        printf '%s\n' "$cand"
        return 0
    done <<EOF
$(common_candidates "$v")
EOF
    return 1
}

# 输出 pair:<generic>:<common> | stub:<build>:<common_name> | self:<tree>
probe_layout() {
    local d="$1" v="$2"
    [ -d "$d" ] || return 1

    local vd=""
    if [ "$(basename "$d")" = "$v" ]; then
        vd="$d"
    elif [ -d "$d/$v" ]; then
        vd="$d/$v"
    fi

    local build="" g="" c=""
    if [ -n "$vd" ]; then
        [ -f "$vd/build/Makefile" ] && build="$vd/build"
        if [ -d "$vd/headers" ]; then
            g="$(pick_generic "$vd/headers" "$v" || true)"
            if [ -n "$g" ]; then
                c="$(find_common_beside "$vd/headers" "$v" "$g" || true)"
            fi
        fi
    fi
    if [ -z "$build" ] && [ -f "$d/build/Makefile" ]; then
        build="$d/build"
    fi
    if [ -z "$g" ]; then
        g="$(pick_generic "$d" "$v" || true)"
    fi
    if [ -n "$g" ] && [ -z "$c" ]; then
        c="$(find_common_beside "$d" "$v" "$g" || true)"
    fi

    # 1) 老 Debian stub：Makefile 里硬编码 /usr/src
    if [ -n "$build" ] && is_stub_makefile "$build/Makefile"; then
        local info common_abs arch_abs
        info="$(stub_info "$build/Makefile")"
        common_abs="${info%%|*}"
        arch_abs="${info#*|}"
        echo "stub:$build:$(basename "$common_abs")"
        return 0
    fi

    # 2) 已整理好的 headers/ 结构，或 Ubuntu 的 common+generic 兄弟目录
    if [ -n "$g" ]; then
        if [ -n "$c" ] && [ -d "$c" ]; then
            echo "pair:$g:$c"
        else
            echo "self:$g"
        fi
        return 0
    fi

    # 3) 单目录 / RHEL kernels/<ver>
    if [ -n "$c" ] && [ -f "$c/Makefile" ]; then
        echo "self:$c"; return 0
    fi
    if [ -f "$d/kernels/$v/Makefile" ]; then
        echo "self:$d/kernels/$v"; return 0
    fi
    if [ -f "$d/Makefile" ] && [ -f "$d/include/linux/version.h" ]; then
        echo "self:$d"; return 0
    fi
    return 1
}

apt_download_headers() {
    local v="$1" d="$2"
    command -v apt-get >/dev/null 2>&1 || return 1
    command -v dpkg-deb >/dev/null 2>&1 || return 1

    local arch base
    arch="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
    base="$v"
    case "$v" in
        *-amd64|*-arm64|*-i386|*-armhf|*-ppc64el|*-s390x|*-riscv64) base="${v%-*}" ;;
    esac

    local pairs=(
        "linux-headers-$base-common linux-headers-$v"
        "linux-headers-$v linux-headers-$v-generic"
        "linux-headers-$v-common linux-headers-$v-$arch"
        "linux-headers-$v"
    )
    local pair
    for pair in "${pairs[@]}"; do
        rm -rf "$d/dl" "$d/root"; mkdir -p "$d/dl"
        log "尝试 apt-get download: $pair"
        # shellcheck disable=SC2086
        if ( cd "$d/dl" && apt-get download $pair >/dev/null 2>&1 ); then
            local ok=1 f
            for f in "$d/dl"/*.deb; do
                [ -f "$f" ] || { ok=0; break; }
                dpkg-deb -x "$f" "$d/root" || ok=0
            done
            if [ "$ok" -eq 1 ]; then
                if probe_layout "$d/root/usr/src" "$v" >/dev/null 2>&1; then
                    return 0
                fi
            fi
        fi
    done
    return 1
}

resolve_sources() {
    local v="$1" d="$2" layout=""

    layout="$(probe_layout "$d" "$v" 2>/dev/null || true)"

    if [ -z "$layout" ] && [ -f "/lib/modules/$v/build/Makefile" ]; then
        local b
        b="$(readlink -f "/lib/modules/$v/build")"
        layout="$(probe_layout "$(dirname "$b")" "$v" 2>/dev/null || true)"
        [ -n "$layout" ] || layout="self:$b"
    fi

    if [ -z "$layout" ] && [ "$DO_DOWNLOAD" -eq 1 ]; then
        mkdir -p "$WORK/dlroot"
        if apt_download_headers "$v" "$WORK/dlroot"; then
            layout="$(probe_layout "$WORK/dlroot/root/usr/src" "$v")"
        fi
    fi

    [ -n "$layout" ] || die "找不到 $v 的内核 headers；检查 --srcdir，或加 --download（apt 源里要有该版本）"
    printf '%s\n' "$layout"
}

# ---------------------------------------------------------------------------
# staging
# ---------------------------------------------------------------------------
copy_tree() {
    local src="$1" dst="$2"
    mkdir -p "$dst"
    if cp -al "$src/." "$dst/" 2>/dev/null; then
        return 0
    fi
    cp -a "$src/." "$dst/"
}

count_links() { find "$1" -type l 2>/dev/null | wc -l | tr -d ' '; }

find_common_dir() {
    # $1=<ver> 目录（build 的父目录或 srcdir） $2=common_name
    local vd="$1" name="$2" cand
    for cand in "$vd/$name" "$vd/source" "$vd/../$name" "$vd/../source"; do
        if [ -d "$cand" ] && [ -f "$cand/Makefile" ]; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    return 1
}

make_stage_from_pair() {
    local gen="$1" com="$2" v="$3"
    local gname cname
    gname="$(basename "$gen")"
    mkdir -p "$STAGE/$v/headers"
    log "复制 generic: $gen -> headers/$gname"
    copy_tree "$gen" "$STAGE/$v/headers/$gname"
    if [ -d "$com" ]; then
        cname="$(basename "$com")"
        [ "$cname" = "$gname" ] && cname="$gname.common"
        log "复制 common : $com -> headers/$cname"
        copy_tree "$com" "$STAGE/$v/headers/$cname"
    fi
    ln -sfn "headers/$gname" "$STAGE/$v/build"
}

make_stage_from_self() {
    local tree="$1" v="$2" tname
    tname="$(basename "$tree")"
    mkdir -p "$STAGE/$v/headers"
    log "复制自包含树: $tree -> headers/$tname"
    copy_tree "$tree" "$STAGE/$v/headers/$tname"
    ln -sfn "headers/$tname" "$STAGE/$v/build"
}

patch_stub_makefile() {
    local mf="$1" common_name="$2"
    [ -f "$mf" ] || die "stub Makefile 不存在: $mf"
    local tmp="$mf.tmp"
    sed \
        -e "s|-C[[:space:]][^[:space:]]*/usr/src/[^[:space:]]*|-C \$(CURDIR)/../$common_name|g" \
        -e "s|O=[^[:space:]]*/usr/src/[^[:space:]]*|O=\$(CURDIR)|g" \
        -e "s|^[[:space:]]*include[[:space:]][^[:space:]]*/usr/src/[^[:space:]]*|include \$(CURDIR)/../$common_name/Makefile|g" \
        "$mf" > "$tmp" || die "改写 stub Makefile 失败"
    mv -f "$tmp" "$mf"
    if grep -q '/usr/src/linux-headers-' "$mf"; then
        warn "stub Makefile 中仍有 /usr/src 绝对路径，可能漏改："
        grep -n '/usr/src/linux-headers-' "$mf" | sed 's/^/  /' >&2
    fi
    log "已改写 stub Makefile -> 相对路径 ($common_name)"
}

make_stage_from_stub() {
    local build="$1" common_name="$2" v="$3" arch_name="$4"
    local vd
    vd="$(dirname "$build")"
    local com
    com="$(find_common_dir "$vd" "$common_name")" || \
        com="$(find_common_dir "$SRCDIR" "$common_name")" || \
        die "找不到 common 目录（$common_name）；老 Debian 需要 linux-headers-<base>-common 或 source/"

    mkdir -p "$STAGE/$v/headers"
    log "复制 arch 树: $build -> headers/$arch_name"
    copy_tree "$build" "$STAGE/$v/headers/$arch_name"
    log "复制 common : $com -> headers/$common_name"
    copy_tree "$com" "$STAGE/$v/headers/$common_name"

    patch_stub_makefile "$STAGE/$v/headers/$arch_name/Makefile" "$common_name"
    ln -sfn "headers/$arch_name" "$STAGE/$v/build"
}

# ---------------------------------------------------------------------------
# 打包与校验
# ---------------------------------------------------------------------------
# 不需要打进包里的中间产物：编译残留的 .o/.ko/.cmd、编辑器备份等。
# 注意不能排除 Module.symvers（外部模块编译需要）和 include/generated/*.h。
EXCLUDES=(
    "*.o" "*.ko" "*.cmd" "*.mod" "*.mod.c" "*.su" "*.gcno"
    "*.tmp" "*.bak" "*.orig" "*.rej" "*~" "*.swp"
)

report_excludes() {
    local v="$1" pat n total=0
    for pat in "${EXCLUDES[@]}"; do
        n="$(find "$STAGE/$v" -name "$pat" 2>/dev/null | wc -l | tr -d ' ')"
        [ "$n" -gt 0 ] && total=$((total + n))
    done
    log "排除中间产物   : $total 个（*.o/*.ko/*.cmd 等）"
}

do_zip() {
    local out="$1" v="$2"
    need_cmd zip
    rm -f "$out"
    local args=()
    local pat
    for pat in "${EXCLUDES[@]}"; do args+=(-x "$pat"); done
    ( cd "$STAGE" && zip -r -y -fz -q "$out" "$v" "${args[@]}" ) || die "zip 打包失败"
}

do_tar() {
    local out="$1" v="$2"
    need_cmd tar
    rm -f "$out"
    local args=()
    local pat
    for pat in "${EXCLUDES[@]}"; do args+=(--exclude="$pat"); done
    ( cd "$STAGE" && tar -czpf "$out" "${args[@]}" "$v" ) || die "tar 打包失败"
}

check_extracted() {
    local dst="$1" v="$2" src_links="$3"
    local build="$dst/$v/build"
    [ -f "$build/Makefile" ] || die "解压后缺少 $v/build/Makefile"

    if grep -q '/usr/src/linux-headers-' "$build/Makefile"; then
        die "解压后 build/Makefile 仍含 /usr/src 绝对路径（stub 未改写）"
    fi

    local hdr=""
    local cand
    for cand in "$build/include/uapi/linux/net_tstamp.h" \
                "$dst/$v"/headers/*/include/uapi/linux/net_tstamp.h; do
        if [ -f "$cand" ]; then hdr="$cand"; break; fi
    done
    [ -n "$hdr" ] || die "解压后找不到 net_tstamp.h"
    if head -n 3 "$hdr" | grep -q 'NO_APP\|LVU\|wildcard'; then
        die "解压后 $hdr 内容错乱，检查 zip/unzip 版本"
    fi

    local got_links
    got_links="$(count_links "$dst/$v")"
    log "symlink: 源=$src_links 解压后=$got_links"
    if [ "$src_links" -ne "$got_links" ]; then
        die "symlink 数量不一致：打包/解压丢了链接（应使用 zip -y 或 tar）"
    fi

    if [ "$VERIFY_BUILD" -eq 1 ] && command -v make >/dev/null 2>&1; then
        local rel
        rel="$(make -s -C "$build" kernelrelease 2>"$WORK/kernelrelease.err" || true)"
        if [ -n "$rel" ]; then
            log "make kernelrelease => $rel"
        else
            warn "make kernelrelease 失败："
            tail -n 5 "$WORK/kernelrelease.err" | sed 's/^/  /' >&2
        fi
    fi
}

verify_zip() {
    local file="$1" v="$2" src_links="$3" dst="$WORK/verify"
    need_cmd unzip
    unzip -t "$file" >/dev/null 2>&1 || die "zip 完整性校验失败（unzip -t）：$file"
    rm -rf "$dst"; mkdir -p "$dst"
    unzip -q "$file" -d "$dst" || die "解压测试失败"
    check_extracted "$dst" "$v" "$src_links"
    rm -rf "$dst"
}

verify_tar() {
    local file="$1" v="$2" src_links="$3" dst="$WORK/verify_tar"
    tar -tzf "$file" >/dev/null 2>&1 || die "tar 完整性校验失败：$file"
    rm -rf "$dst"; mkdir -p "$dst"
    tar -xzpf "$file" -C "$dst" || die "解压测试失败"
    check_extracted "$dst" "$v" "$src_links"
    rm -rf "$dst"
}

print_next_steps() {
    local v="$1" out="$2"
    printf '\n'
    log "打包完成: $out"
    cat <<EOF

在目标机/容器里使用：

  unzip -q $(basename "$out") -d /root/code/code/linux/kernel/
  # 得到 /root/code/code/linux/kernel/$v/build

  cd <repo>/kernel/con_kernel
  CC=gcc-11 bash build_one.sh $v /root/code/code/linux/kernel/$v/build
  # 或者直接：
  make KPATH=/root/code/code/linux/kernel/$v/build

注意：
  - 必须用 unzip / tar 解压；不要用 python -m zipfile 或图形工具，
    它们可能把 symlink 解成普通文件。
  - 老 Debian（stub Makefile）的绝对路径已在打包时改写为相对路径，
    所以解压到任意目录都能编，不再需要 /usr/src 下的软链。
  - 目标机不需要 /lib/modules/$v。
EOF
}

main() {
    parse_args "$@"
    local v="$VERSION"

    [ -d "$SRCDIR" ] || die "srcdir 不存在: $SRCDIR"
    if [ -z "$OUT" ]; then
        OUT="$(pwd)/linux-headers-$v.zip"
    fi
    local ext=".zip"
    [ "$FORMAT" = "tar" ] && ext=".tar.gz"
    case "$OUT" in
        *.zip|*.tar.gz|*.tgz) ;;
        *) OUT="$OUT$ext";;
    esac

    WORK="$(mktemp -d /tmp/pack_kernel_headers.XXXXXX)" || die "创建临时目录失败"
    STAGE="$WORK/stage"
    mkdir -p "$STAGE"

    log "kernel version : $v"
    log "srcdir         : $SRCDIR"

    local layout mode
    layout="$(resolve_sources "$v" "$SRCDIR")"
    mode="${layout%%:*}"
    log "layout         : $mode"

    case "$mode" in
        pair)
            local rest gen com
            rest="${layout#pair:}"
            gen="${rest%%:*}"
            com="${rest#*:}"
            log "  generic      : $gen"
            log "  common       : $com"
            make_stage_from_pair "$gen" "$com" "$v"
            ;;
        stub)
            local rest build common_name arch_name info
            rest="${layout#stub:}"
            build="${rest%%:*}"
            common_name="${rest#*:}"
            info="$(stub_info "$build/Makefile")"
            arch_name="$(basename "${info#*|}")"
            case "$arch_name" in ""|*/*) arch_name="linux-headers-$v";; esac
            log "  build        : $build"
            log "  common_name  : $common_name"
            log "  arch_name    : $arch_name"
            make_stage_from_stub "$build" "$common_name" "$v" "$arch_name"
            ;;
        self)
            local tree
            tree="${layout#self:}"
            log "  tree         : $tree"
            make_stage_from_self "$tree" "$v"
            ;;
        *)
            die "内部错误：未知 layout '$layout'";;
    esac

    local src_links
    src_links="$(count_links "$STAGE/$v")"
    log "symlink 数量   : $src_links"
    log "staging 大小   : $(du -sh "$STAGE/$v" | awk '{print $1}')"
    report_excludes "$v"

    if [ "$FORMAT" = "zip" ] || [ "$FORMAT" = "both" ]; then
        local zout="$OUT"
        [ "$FORMAT" = "both" ] && zout="$(printf '%s' "$OUT" | sed 's/\.tar\.gz$/.zip/')"
        do_zip "$zout" "$v"
        log "zip 大小       : $(du -h "$zout" | awk '{print $1}')"
        verify_zip "$zout" "$v" "$src_links"
        print_next_steps "$v" "$zout"
    fi

    if [ "$FORMAT" = "tar" ] || [ "$FORMAT" = "both" ]; then
        local tout="$OUT"
        if [ "$FORMAT" = "both" ]; then
            tout="$(printf '%s' "$OUT" | sed 's/\.zip$/.tar.gz/')"
        fi
        do_tar "$tout" "$v"
        log "tar 大小       : $(du -h "$tout" | awk '{print $1}')"
        verify_tar "$tout" "$v" "$src_links"
    fi

    trap - EXIT
    cleanup
    exit 0
}

main "$@"