#!/usr/bin/env bash
# ============================================================================
# driver_refcount_stress.sh
#   专门针对 osec_base 引用计数做破坏性压力测试（driver 模式）
#
# 目标：用最大可能性让 MagicArmor_0 在“不该退出”的时刻被 SIGKILL，
#       然后检查 /sys/module/osec_base/refcnt 是否回到 0；不为 0 即 FAIL。
#
# 用法（root）：
#   sudo ./driver_refcount_stress.sh
#   sudo ./driver_refcount_stress.sh --reps 30 --stage mixed --delay-max 3000
#   sudo ./driver_refcount_stress.sh --stage startup --reps 50 --delay-max 800
#   sudo ./driver_refcount_stress.sh --stage workload --reps 10 --threads 8 --delay-max 5000
#
# 参数：
#   --reps N          重复次数，默认 10
#   --stage S         startup | init | ready | workload | mixed，默认 mixed
#                       startup  : 启动后随机 0..delay-max ms 就 kill（可能打断驱动加载前的初始化）
#                       init     : 等 osec_base 刚加载出来就 kill（打断驱动/后端早期初始化）
#                       ready    : 等驱动加载成功、defense_switch 下发完成后 kill
#                       workload : 等就绪，启动文件/exec/config churn 压力，随机延迟后 kill
#                       mixed    : 按 startup -> init -> ready -> workload 轮换
#   --delay-max MS    kill 前随机延迟上限（毫秒），默认 3000
#   --threads N       文件压力并发线程数，默认 4
#   --out FILE        报告路径
#   --keep            保留临时目录
#
# 原理：
#   1. 复用 policy_stress_test.sh 的策略生成、helper、启动/恢复逻辑；
#   2. 每轮重新启动 driver 后端，按 stage 选择 kill 时机；
#   3. kill 后立即停掉压力进程，轮询 refcnt（0.2/0.5/1/2/5s），再尝试 rmmod；
#   4. 只要某轮 refcnt != 0 或 rmmod 失败，立即 FAIL 并停止（避免把坏状态带到下一轮）；
#   5. 全程运行中 refcnt>0 是正常的（后端打开 /proc fd），只看 kill 后是否归零。
# ============================================================================
set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# 主脚本底部有 source guard，source 时不会执行 main
source "$SCRIPT_DIR/policy_stress_test.sh"

REPS=10
STAGE="mixed"
DELAY_MAX_MS=3000
THREADS=4
OUT=""
KEEP=0
FAIL=0
STRESS_PIDS=""
STOP_FILE=""
STRESSORS_ACTIVE=0

usage() { sed -n '2,34p' "$0"; }

parse_stress_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --reps) REPS="$2"; shift 2;;
            --stage) STAGE="$2"; shift 2;;
            --delay-max) DELAY_MAX_MS="$2"; shift 2;;
            --threads) THREADS="$2"; shift 2;;
            --out) OUT="$2"; shift 2;;
            --keep) KEEP=1; shift;;
            -h|--help) usage; exit 0;;
            *) echo "unknown arg: $1" >&2; usage; exit 2;;
        esac
    done
    case "$STAGE" in startup|init|ready|workload|mixed) ;; *) echo "--stage 只能是 startup|init|ready|workload|mixed" >&2; exit 2;; esac
    case "$REPS" in ''|*[!0-9]*) echo "--reps 必须是数字" >&2; exit 2;; esac
    case "$DELAY_MAX_MS" in ''|*[!0-9]*) echo "--delay-max 必须是数字" >&2; exit 2;; esac
    case "$THREADS" in ''|*[!0-9]*) echo "--threads 必须是数字" >&2; exit 2;; esac
}

ms_sleep() {
    local ms="$1"
    [ "$ms" -le 0 ] 2>/dev/null && return 0
    sleep "$(awk -v ms="$ms" 'BEGIN{printf "%.3f", ms/1000}')"
}

rand_ms() {
    local max="$1"
    [ "$max" -le 0 ] 2>/dev/null && { echo 0; return; }
    echo $((RANDOM % (max + 1)))
}

stop_stressors() {
    [ -n "$STOP_FILE" ] && rm -f "$STOP_FILE" 2>/dev/null || true
    local p i
    for p in $STRESS_PIDS; do
        kill -9 "$p" >/dev/null 2>&1 || true
    done
    pkill -9 -x filestress >/dev/null 2>&1 || true
    pkill -9 -x procstress >/dev/null 2>&1 || true
    for i in $(seq 1 20); do
        pgrep -x filestress >/dev/null 2>&1 || pgrep -x procstress >/dev/null 2>&1 || break
        sleep 0.1
    done
    STRESS_PIDS=""
    STRESSORS_ACTIVE=0
}

start_stressors() {
    STOP_FILE="$WORK/refcnt_stress.stop"
    : > "$STOP_FILE"
    local i
    for i in $(seq 1 "$THREADS"); do
        (
            while [ -f "$STOP_FILE" ]; do
                run_user "$BINDIR/filestress" create "$PROT_DIR" 20 >/dev/null 2>&1
                run_user "$BINDIR/filestress" rename "$PROT_DIR" 20 >/dev/null 2>&1
                run_user "$BINDIR/filestress" ancestor "$DEEP_BASE" 10 >/dev/null 2>&1
                repair_ancestor
            done
        ) &
        STRESS_PIDS="$STRESS_PIDS $!"
    done
    (
        while [ -f "$STOP_FILE" ]; do
            run_user "$BINDIR/procstress" "$PROC_BIN" 10 >/dev/null 2>&1
        done
    ) &
    STRESS_PIDS="$STRESS_PIDS $!"
    (
        while [ -f "$STOP_FILE" ]; do
            # 反复 UpdateConfig，让后端不断写 /proc/osec/defense_switch 和 BPF maps
            LOG_QUIET=1 apply_switches_grpc >/dev/null 2>&1
            sleep 0.05
        done
    ) &
    STRESS_PIDS="$STRESS_PIDS $!"
    STRESSORS_ACTIVE=1
    log "stressors started: file_threads=$THREADS exec_threads=1 config_churn=1"
}

show_diagnostics() {
    log "持有 osec 文件的进程:"
    osec_fd_holders | while IFS= read -r l; do log "  $l"; done
    log "lsmod: $(lsmod | awk '$1=="osec_base"{print}')"
    log "dmesg tail:"
    dmesg 2>/dev/null | tail -n 20 | while IFS= read -r l; do log "  $l"; done
}

check_after_kill() {
    local rep="$1" stage="$2" pid before after loaded t prev rc i
    pid=$(backend_live_pid)
    if [ -z "$pid" ]; then
        log "ERROR: 后端不在运行，无法执行 kill"
        return 1
    fi
    before=$(module_refcnt)
    log "kill 前: pid=$pid refcnt=$before stage=$stage"

    if command -v killall >/dev/null 2>&1; then
        killall -9 MagicArmor_0 >/dev/null 2>&1 || true
    else
        kill -9 "$pid" >/dev/null 2>&1 || true
    fi
    for i in $(seq 1 40); do
        [ -z "$(backend_live_pid)" ] && break
        sleep 0.25
    done

    # 先停压力进程，再检查引用计数；否则 rmmod 会被活跃 syscall 的临时引用挡住
    [ "$STRESSORS_ACTIVE" -eq 1 ] && stop_stressors

    prev=0
    for t in 200 500 1000 2000 5000; do
        ms_sleep $((t - prev)); prev=$t
        rc=$(module_refcnt)
        loaded="no"; module_loaded && loaded="yes"
        log "  t=$t ms loaded=$loaded refcnt=$rc"
    done

    after=$(module_refcnt)
    loaded="no"; module_loaded && loaded="yes"
    if [ "$loaded" = "no" ]; then
        log "PASS: osec_base 已不在内核中（kill 时还未完成加载或已自动卸载）"
        return 0
    fi
    if [ "$after" != "0" ]; then
        log "FAIL: MagicArmor_0 退出后 osec_base refcnt=$after（应为 0）"
        show_diagnostics
        return 1
    fi
    if rmmod osec_base >/dev/null 2>&1; then
        log "PASS: refcnt=0，rmmod 成功"
        return 0
    fi
    log "FAIL: refcnt=0 但 rmmod 失败（可能仍有活跃 syscall/hook 临时引用）"
    show_diagnostics
    return 1
}

start_fresh_driver() {
    local stage="$1" d
    stop_backend
    stop_defense_switch_fallback
    if ! unload_driver 1; then
        log "ERROR: osec_base 无法卸载（refcnt=$(module_refcnt)），停止压力测试"
        return 1
    fi
    rm -f /opt/osec/driver_fail_count 2>/dev/null || true
    if ! patch_policies >/dev/null; then
        log "ERROR: 写测试策略失败"
        return 1
    fi
    if ! start_backend driver; then
        log "ERROR: 后端启动失败"
        return 1
    fi

    if [ "$stage" = "startup" ]; then
        d=$(rand_ms "$DELAY_MAX_MS")
        [ "$DELAY_MAX_MS" -le 0 ] && d=100
        log "startup 阶段：启动后 $d ms 执行 SIGKILL（打断加载前的初始化）"
        ms_sleep "$d"
        return 0
    fi

    if [ "$stage" = "init" ]; then
        local i
        for i in $(seq 1 100); do
            module_loaded && break
            sleep 0.1
        done
        if ! module_loaded; then
            log "ERROR: init 阶段 10s 内 osec_base 未加载"
            stop_backend
            return 1
        fi
        d=$(rand_ms 200)
        log "init 阶段：osec_base 刚加载，$d ms 后 SIGKILL（打断早期初始化/策略下发）"
        ms_sleep "$d"
        return 0
    fi

    if ! wait_phase driver; then
        log "ERROR: 驱动就绪/策略下发失败"
        stop_backend
        return 1
    fi
    if ! ensure_driver_protection; then
        log "ERROR: defense_switch 下发失败"
        stop_backend
        return 1
    fi

    if [ "$stage" = "workload" ]; then
        start_stressors
        d=$(rand_ms "$DELAY_MAX_MS")
        [ "$d" -lt 300 ] && d=300
        log "workload 阶段：压力运行 $d ms 后 SIGKILL"
        ms_sleep "$d"
    else
        d=$(rand_ms "$DELAY_MAX_MS")
        [ "$d" -gt 0 ] && { log "ready 阶段：延迟 $d ms 后 SIGKILL"; ms_sleep "$d"; }
    fi
    return 0
}

print_summary() {
    section "summary"
    log "reps=$REPS stage=$STAGE delay_max_ms=$DELAY_MAX_MS threads=$THREADS"
    if [ "$FAIL" -eq 0 ]; then
        log "RESULT: PASS（所有轮次 SIGKILL 后 refcnt 均为 0，且 rmmod 成功）"
    else
        log "RESULT: FAIL（有轮次 refcnt!=0 或 rmmod 失败，见上方详情）"
    fi
    log "说明：运行中 refcnt>0 是正常的（后端打开 /proc fd）；只有 kill 后不为 0 才是泄漏。"
}

main() {
    parse_stress_args "$@"
    require_root
    check_prereqs
    mkdir -p "$BINDIR" "$FIXDIR" "$BACKUP" || die "创建临时目录失败"

    if [ -z "$OUT" ]; then
        OUT="$(pwd)/driver_refcount_$(date +%Y%m%d_%H%M%S).txt"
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

    log "OSEC osec_base 引用计数破坏性压力测试"
    log "date=$(date '+%F %T') kernel=$(uname -r) run_user=$RUN_USER"
    log "original_mode=$ORIG_MODE was_osec=$WAS_OSEC was_agent=$WAS_AGENT original_backend_alive=$ORIG_BACKEND_ALIVE"
    log "config: reps=$REPS stage=$STAGE delay_max_ms=$DELAY_MAX_MS threads=$THREADS"

    stop_services || die "无法停止现有后端"
    unload_driver 1 || die "osec_base 卸载失败（refcnt=$(module_refcnt)）"
    backup_all || die "备份 net_info.ini/DB 失败"
    BACKUP_DONE=1

    # 固定 full/protect：文件 hook + 进程 exec 事件都给驱动施加压力
    SCOPE="full"
    TEST_MODE="protect"
    OPS=200
    PROC_OPS=20
    prepare_phase_config driver
    build_helpers
    build_fixtures
    patch_policies >/dev/null || die "写测试策略失败"

    local rep stage
    for rep in $(seq 1 "$REPS"); do
        stage="$STAGE"
        if [ "$STAGE" = "mixed" ]; then
            case $(( (rep - 1) % 4 )) in
                0) stage="startup";;
                1) stage="init";;
                2) stage="ready";;
                3) stage="workload";;
            esac
        fi
        section "iteration $rep/$REPS stage=$stage"
        if ! start_fresh_driver "$stage"; then
            FAIL=1
            break
        fi
        if ! check_after_kill "$rep" "$stage"; then
            FAIL=1
            stop_stressors
            break
        fi
        stop_stressors
    done

    print_summary
    restore_env
    exit "$FAIL"
}

main "$@"