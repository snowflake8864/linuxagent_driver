#!/usr/bin/env bash
# ============================================================================
# policy_delete_regression.sh
#   策略删除回归：验证删除目录保护策略后，已删除规则不再拦截
#   create / rename / 祖先目录 rename（重点验证 e9c7164 的反向包含检查
#   不会因为 rule_entry_t.root 残留而继续命中）。
#
# 用法（root）：
#   sudo ./policy_delete_regression.sh
#   sudo ./policy_delete_regression.sh --cycles 5
#   sudo ./policy_delete_regression.sh --cycles 3 --out /tmp/delete_regression.txt
#
# 流程（driver 模式）：
#   1. 加载测试策略（目录 + 精确文件），确认 create/rename/ancestor 都被拦截；
#   2. 通过本地 gRPC DirPolicyService/UpdateDirPolicy 下发空规则，
#      让后端走 commit_dir_policy -> set_protect_dir([]) -> clear/rebuild，
#      此时模块保持加载，不清零内核状态；
#   3. 确认 create/rename/ancestor 都变成允许（blocked=0）；
#      如果还能拦截，说明删除后 root/rule 残留，直接 FAIL；
#   4. 通过停后端 + 重写 DB + 重启后端重新加载策略，确认再次被拦截；
#   5. 重复 2~4 共 --cycles 轮，覆盖多次删除/重下发；
#   6. 清理并恢复原始 DB / net_info.ini / 后端。
#
# 说明：
#   - 只测 driver；eBPF 当前 .o 不含祖先规则，跳过；
#   - 测试策略只写 dir_policy（scope=file），不动进程策略；
#   - 删除使用 gRPC 空规则，模块不卸载，能真实暴露 root/rule 残留。
# ============================================================================
set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# 主脚本底部有 source guard，source 时不会执行 main
source "$SCRIPT_DIR/policy_stress_test.sh"

CYCLES=3
OUT=""
KEEP=0
FAIL=0

usage() { sed -n '2,32p' "$0"; }

parse_delete_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --cycles) CYCLES="$2"; shift 2;;
            --out) OUT="$2"; shift 2;;
            --keep) KEEP=1; shift;;
            -h|--help) usage; exit 0;;
            *) echo "unknown arg: $1" >&2; usage; exit 2;;
        esac
    done
    case "$CYCLES" in ''|*[!0-9]*) echo "--cycles 必须是数字" >&2; exit 2;; esac
    [ "$CYCLES" -ge 1 ] || { echo "--cycles 必须 >= 1" >&2; exit 2; }
}

num() {
    local v
    v=$(field "$1" "$2")
    [ -n "$v" ] || v=0
    echo "$v"
}

probe_create()  { run_user "$BINDIR/filestress" create  "$PROT_DIR"  1 2>&1; }
probe_rename()  { run_user "$BINDIR/filestress" rename  "$PROT_DIR"  1 2>&1; }
probe_ancestor(){ run_user "$BINDIR/filestress" ancestor "$DEEP_BASE" 1 2>&1; }

verify_protected() {
    local tag="$1" c r a
    c=$(probe_create); repair_ancestor
    r=$(probe_rename); repair_ancestor
    a=$(probe_ancestor); repair_ancestor
    log "verify[$tag] create:  $c"
    log "verify[$tag] rename:  $r"
    log "verify[$tag] ancestor:$a"
    [ "$(num "$c" blocked)" -ge 1 ] && \
    [ "$(num "$r" blocked)" -ge 1 ] && \
    [ "$(num "$a" blocked)" -ge 1 ]
}

verify_allowed() {
    local tag="$1" c r a
    c=$(probe_create); repair_ancestor
    r=$(probe_rename); repair_ancestor
    a=$(probe_ancestor); repair_ancestor
    log "verify[$tag] create:  $c"
    log "verify[$tag] rename:  $r"
    log "verify[$tag] ancestor:$a"
    [ "$(num "$c" ok)" -ge 1 ] && [ "$(num "$c" blocked)" -eq 0 ] && \
    [ "$(num "$r" ok)" -ge 1 ] && [ "$(num "$r" blocked)" -eq 0 ] && \
    [ "$(num "$a" ok)" -ge 1 ] && [ "$(num "$a" blocked)" -eq 0 ]
}

delete_policy_via_grpc() {
    local out i
    wait_grpc || { log "ERROR: gRPC 服务不可用"; return 1; }
    for i in $(seq 1 30); do
        out=$(grpcurl -plaintext -import-path "$PROTO_DIR" \
            -proto common.proto -proto dir_policy.proto \
            -d '{"rules":[]}' -connect-timeout 2 -max-time 5 \
            "$GRPC_ADDR" dir_policy.DirPolicyService/UpdateDirPolicy 2>&1) || true
        if printf '%s' "$out" | grep -q '"success": true'; then
            log "delete policy: $out"
            sleep 1
            return 0
        fi
        sleep 1
    done
    log "ERROR: UpdateDirPolicy 删除失败（30s 内未成功）: $out"
    return 1
}

readd_policy() {
    local tag="$1"
    stop_backend
    if ! unload_driver 1; then
        log "ERROR: 重载前 osec_base 卸载失败 refcnt=$(module_refcnt)"
        return 1
    fi
    if ! patch_policies >/dev/null; then
        log "ERROR: 重写测试策略失败"
        return 1
    fi
    if ! start_backend driver; then
        log "ERROR: 重载后端启动失败"
        return 1
    fi
    if ! wait_phase driver; then
        log "ERROR: 重载后策略未下发"
        stop_backend
        return 1
    fi
    ensure_driver_protection || { log "ERROR: 重载后 defense_switch 失败"; return 1; }
    sleep 1
    verify_protected "$tag"
}

print_summary() {
    section "summary"
    log "cycles=$CYCLES"
    if [ "$FAIL" -eq 0 ]; then
        log "RESULT: PASS（每轮删除后 create/rename/ancestor 均放行，重下发后再次拦截）"
    else
        log "RESULT: FAIL（删除后仍有拦截，说明 rule/root 有残留，见上方 verify 输出）"
    fi
    log "说明：删除走 gRPC 空规则，模块保持加载；重下发走 DB 重写 + 后端重启。"
}

main() {
    parse_delete_args "$@"
    require_root
    check_prereqs
    mkdir -p "$BINDIR" "$FIXDIR" "$BACKUP" || die "创建临时目录失败"

    if [ -z "$OUT" ]; then
        OUT="$(pwd)/policy_delete_regression_$(date +%Y%m%d_%H%M%S).txt"
    fi
    if ! : > "$OUT" 2>/dev/null; then
        OUT="$(printf '%s' "$OUT" | sed 's/\.txt$/.log/')"
        : > "$OUT" || die "无法写报告: $OUT"
    fi

    ORIG_MODE="$(current_mode)"
    [ "$ORIG_MODE" = "ebpf" ] || ORIG_MODE="driver"
    systemctl is-active osec.service >/dev/null 2>&1 && WAS_OSEC=1
    systemctl is-active agent_manager.service >/dev/null 2>&1 && WAS_AGENT=1
    [ -n "$(backend_live_pid)" ] && ORIG_BACKEND_ALIVE=1

    trap restore_env EXIT INT TERM HUP

    log "OSEC 策略删除回归（e9c7164 反向祖先检查）"
    log "date=$(date '+%F %T') kernel=$(uname -r) run_user=$RUN_USER"
    log "original_mode=$ORIG_MODE was_osec=$WAS_OSEC was_agent=$WAS_AGENT original_backend_alive=$ORIG_BACKEND_ALIVE"
    log "cycles=$CYCLES"

    stop_services || die "无法停止现有后端"
    unload_driver 1 || die "osec_base 卸载失败 refcnt=$(module_refcnt)"
    backup_all || die "备份 net_info.ini/DB 失败"
    BACKUP_DONE=1

    # 只测目录策略，避免进程策略干扰
    SCOPE="file"
    TEST_MODE="protect"
    OPS=20
    PROC_OPS=1
    prepare_phase_config driver
    build_helpers
    build_fixtures
    patch_policies >/dev/null || die "写测试策略失败"

    if ! start_backend driver; then die "后端启动失败"; fi
    if ! wait_phase driver; then die "策略未下发"; fi
    ensure_driver_protection || die "defense_switch 下发失败"
    sleep 1

    log ""
    log "== 初始策略验证 =="
    if ! verify_protected "initial"; then
        log "ERROR: 初始策略未生效，无法继续删除回归"
        FAIL=1
    fi

    local cycle
    for cycle in $(seq 1 "$CYCLES"); do
        [ "$FAIL" -eq 0 ] || break
        section "第 $cycle/$CYCLES 轮：删除策略"
        if ! delete_policy_via_grpc; then
            FAIL=1
            break
        fi
        if ! verify_allowed "delete-$cycle"; then
            log "FAIL: 第 $cycle 轮删除后仍被拦截，规则/root 有残留"
            FAIL=1
            break
        fi
        log "PASS: 第 $cycle 轮删除后 create/rename/ancestor 均已放行"

        section "第 $cycle/$CYCLES 轮：重新下发策略"
        if ! readd_policy "readd-$cycle"; then
            log "FAIL: 第 $cycle 轮重新下发后未恢复拦截"
            FAIL=1
            break
        fi
        log "PASS: 第 $cycle 轮重新下发后再次拦截"
    done

    print_summary
    restore_env
    exit "$FAIL"
}

main "$@"
