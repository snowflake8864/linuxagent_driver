#!/usr/bin/env bash
# ============================================================================
# policy_stress_test.sh  (v2)
#   自动生成测试策略 -> 分别用 driver / eBPF 后端触发命中 -> 统计性能与命中
#   -> driver 破坏性测试（SIGKILL 后检查 osec_base 引用计数）-> 恢复环境
#
# 用法（root）：
#   sudo ./policy_stress_test.sh
#   sudo ./policy_stress_test.sh --mode protect --scope full --ops 20000
#   sudo ./policy_stress_test.sh --modes driver --skip-destructive
#   sudo ./policy_stress_test.sh --modes driver,ebpf --mode monitor
#
# 参数：
#   --modes driver,ebpf    要测试的后端顺序（默认 driver,ebpf；eBPF 不可用自动跳过）
#   --mode protect|monitor 策略模式（默认 protect）
#   --scope full|file|proc 测试范围（默认 full）
#   --ops N                每个文件场景的迭代次数（默认 2000）
#   --proc-ops N           进程 fork/exec 次数（默认 500）
#   --out FILE             报告路径
#   --skip-destructive     不执行 driver SIGKILL 引用计数测试
#   --keep                 保留临时目录（默认删除）
#   -h|--help
#
# 之前“没有命中”的三个原因，本版都做了修正：
#   1) 后端在线启动后会立刻从服务器拉策略，把刚写入 DB 的测试策略覆盖掉；
#      本版测试期间把 server 指向 127.0.0.1，强制离线，只使用 DB 里的测试策略。
#   2) 旧版只 stop agent_manager，没有 stop osec.service；osec.service 会把
#      MagicArmor_0 拉起来，导致第二个实例 rmmod 失败并 fallback 到 eBPF，
#      测试实际跑在 eBPF 上（日志里 backend_mode 仍写 driver）。
#   3) 独立启动 MagicArmor_0 时，启动流程只加载 DB 策略，不会自动写
#      /proc/osec/defense_switch；defense_enable 为 0 时 hook 根本不工作。
#      本版启动后显式写入 defense_switch，并用 sanity probe 验证真的命中。
# ============================================================================
set -u
IFS=$' \n\t'

MODES="driver,ebpf"
TEST_MODE="protect"
SCOPE="full"
OPS="2000"
PROC_OPS="500"
OUT=""
SKIP_DESTRUCTIVE=0
KEEP=0

RUN_USER="${SUDO_USER:-$(id -un)}"
NETINFO="${NETINFO:-/opt/osec/net_info.ini}"
DBDIR="${DBDIR:-/opt/osec/db}"
BACKEND_BIN="${BACKEND_BIN:-/exend/rustprj/linux_agent_rust/target/x86_64-unknown-linux-musl/release/MagicArmor_0}"
BACKEND_CWD="${BACKEND_CWD:-/exend/rustprj/linux_agent_rust}"
BACKEND_LOG="${BACKEND_LOG:-/opt/osec/log/backend.log}"
EBPF_DIR="${EBPF_DIR:-/opt/osec/bpf}"
PROTO_DIR="${PROTO_DIR:-/exend/rustprj/linux_agent_rust/crates/grpc_gateway/src/proto}"
GRPC_ADDR="${GRPC_ADDR:-127.0.0.1:50051}"
ALERT_DB="$DBDIR/alert.db"

WORK="$(mktemp -d /tmp/osec_stress.XXXXXX)"
BINDIR="$WORK/bin"
FIXDIR="$WORK/fs"
BACKUP="$WORK/backup"
PROT_DIR="$FIXDIR/protected"
DEEP_BASE="$FIXDIR/deep/a/b"
DEEP_FILE="$DEEP_BASE/c/file.dat"
PROC_BIN="/usr/local/bin/osec_stress_proc_$$"
PROC_HASH=""

ORIG_MODE=""
WAS_OSEC=0
WAS_AGENT=0
ORIG_BACKEND_ALIVE=0
BACKUP_DONE=0
CLEANED=0
FAIL=0
BACKEND_PID=""
DS_PID=""
LOG_OFFSET=0
HIT_DRIVER="skip"
HIT_EBPF="skip"
ANCESTOR_DRIVER="skip"
ANCESTOR_EBPF="skip"
PROC_HIT_DRIVER="skip"
PROC_HIT_EBPF="skip"
DESTRUCTIVE_RESULT="skip"
WANT_FILE_SW=1
WANT_PROC_SW=0
WANT_FILE_PROT=0
WANT_PROC_PROT=0
WANT_EXT_SW=0
WANT_EXT_PROT=0

usage() { sed -n '2,40p' "$0"; }

log() { [ "${LOG_QUIET:-0}" = "1" ] && return 0; printf '%s\n' "$*" | tee -a "$OUT"; }
section() { log ""; log "== $* =="; }
die() { log "ERROR: $*"; exit 1; }

require_root() { [ "$(id -u)" -eq 0 ] || die "请用 sudo/root 运行"; }

run_user() {
    if [ "$(id -u)" -eq 0 ] && [ "$RUN_USER" != "root" ]; then
        if command -v runuser >/dev/null 2>&1; then
            runuser -u "$RUN_USER" -- "$@"
        else
            su -s /bin/sh "$RUN_USER" -c "$(printf '%q ' "$@")"
        fi
    else
        "$@"
    fi
}

current_mode() {
    awk '/^\[BACKEND\]/{f=1;next} /^\[/{f=0} f&&/^MODE=/{sub(/^MODE=/,"");print;exit}' "$NETINFO"
}

module_loaded() { grep -q '^osec_base ' /proc/modules 2>/dev/null; }

module_refcnt() {
    local f="/sys/module/osec_base/refcnt"
    if [ -r "$f" ]; then
        tr -d '[:space:]' < "$f" 2>/dev/null || echo -1
    else
        echo -1
    fi
}

backend_live_pid() {
    ps -eo pid=,stat=,comm= | awk '$3=="MagicArmor_0" && $2 !~ /Z/{print $1; exit}'
}

osec_fd_holders() {
    local p out total=0
    for p in /proc/[0-9]*; do
        [ -d "$p/fd" ] || continue
        out="$(ls -l "$p/fd" 2>/dev/null | grep -E '(/proc/osec|/sys/osec)' | sed 's#.*-> ##' | tr '\n' ' ')" || true
        if [ -n "$out" ]; then
            total=$((total + 1))
            printf 'pid %s: %s\n' "${p##*/}" "$out"
        fi
    done
    [ "$total" -eq 0 ] && echo "none"
}

stop_services() {
    local i
    systemctl stop osec.service >/dev/null 2>&1 || true
    systemctl stop osec_cli.service >/dev/null 2>&1 || true
    systemctl stop agent_manager.service >/dev/null 2>&1 || true
    pkill -9 -x MagicArmorAgent >/dev/null 2>&1 || true
    # 先 TERM：eBPF 后端会走 shutdown() 卸载 XDP/TC/LSM，避免 BPF 程序残留
    pkill -TERM -x MagicArmor_0 >/dev/null 2>&1 || true
    for i in $(seq 1 20); do
        [ -z "$(backend_live_pid)" ] && break
        sleep 0.5
    done
    if [ -n "$(backend_live_pid)" ]; then
        pkill -9 -x MagicArmor_0 >/dev/null 2>&1 || true
        for i in $(seq 1 20); do
            [ -z "$(backend_live_pid)" ] && break
            sleep 0.5
        done
    fi
    # 等待 BPF link/RCU 释放，避免后续 cp/rm 被残留的默认拒绝进程策略拦截
    sleep 2
    if [ -n "$(backend_live_pid)" ]; then
        log "ERROR: 仍有 MagicArmor_0 存活: $(backend_live_pid)"
        return 1
    fi
    return 0
}

unload_driver() {
    local strict="${1:-0}" i
    module_loaded || return 0
    for i in $(seq 1 20); do
        rmmod osec_base >/dev/null 2>&1 || true
        sleep 0.5
        module_loaded || return 0
    done
    log "WARN: osec_base 卸载失败 refcnt=$(module_refcnt)"
    osec_fd_holders | sed 's/^/  holder: /' | while IFS= read -r l; do log "$l"; done
    [ "$strict" = 1 ] && return 1
    return 1
}

backup_all() {
    mkdir -p "$BACKUP" || return 1
    cp -f "$NETINFO" "$BACKUP/net_info.ini" || return 1
    local t
    for t in dir_policy process_policy; do
        cp -a "$DBDIR/$t.db" "$BACKUP/" 2>/dev/null || true
        cp -a "$DBDIR/$t.db-wal" "$BACKUP/" 2>/dev/null || true
        cp -a "$DBDIR/$t.db-shm" "$BACKUP/" 2>/dev/null || true
    done
    return 0
}

restore_files() {
    cp -f "$BACKUP/net_info.ini" "$NETINFO" 2>/dev/null || log "WARN: 恢复 net_info.ini 失败"
    local t
    for t in dir_policy process_policy; do
        rm -f "$DBDIR/$t.db" "$DBDIR/$t.db-wal" "$DBDIR/$t.db-shm"
        cp -a "$BACKUP/$t.db" "$DBDIR/" 2>/dev/null || true
        cp -a "$BACKUP/$t.db-wal" "$DBDIR/" 2>/dev/null || true
        cp -a "$BACKUP/$t.db-shm" "$DBDIR/" 2>/dev/null || true
    done
}

set_cfg() {
    local k="$1" v="$2"
    if grep -q "^${k}=" "$NETINFO"; then
        sed -i "s|^${k}=.*|${k}=${v}|" "$NETINFO"
    else
        log "WARN: $NETINFO 缺少 ${k}，跳过"
    fi
}

set_backend_mode() {
    local m="$1"
    if grep -q '^MODE=' "$NETINFO"; then
        sed -i "s|^MODE=.*|MODE=${m}|" "$NETINFO"
    else
        log "WARN: $NETINFO 缺少 MODE"
    fi
}

cfg_bool() { awk -F= -v k="$1" '$1==k{print $2; exit}' "$NETINFO"; }

prepare_phase_config() {
    local phase="$1"

    # 期望值（用于 gRPC UpdateConfig 与 fallback defense_switch）
    WANT_FILE_SW=1
    WANT_PROC_SW=0
    [ "$SCOPE" != "file" ] && WANT_PROC_SW=1
    WANT_FILE_PROT=0
    WANT_PROC_PROT=0
    if [ "$TEST_MODE" = "protect" ]; then
        [ "$SCOPE" != "proc" ] && WANT_FILE_PROT=1
        [ "$SCOPE" != "file" ] && WANT_PROC_PROT=1
    fi
    if [ "$phase" = "ebpf" ]; then
        # eBPF 进程保护是默认拒绝：未知进程会被拦，连 runuser/seq/cp 都会被拦，
        # 测试 harness 无法运行。文件性能对比阶段关闭进程保护，进程项标记为 miss。
        WANT_PROC_SW=0
        WANT_PROC_PROT=0
    fi

    set_backend_mode "$phase"
    # 关键：测试期间强制离线，避免服务器策略覆盖测试策略
    set_cfg SERVER_IP 127.0.0.1
    set_cfg SERVER_PORT 1
    set_cfg SERVERIPPORT "https://127.0.0.1:1"
    set_cfg CRONTIME 3600
    # 允许离线 gRPC 写配置；即使后端短暂认为在线，UpdateConfig 也不会被拒绝
    set_cfg ALLOW_CONFIG_WRITE_ONLINE 1
    # 文件开关始终为 1：驱动 defense_switch 的 low bits 需要 file/extortion 才能打开 defense
    set_cfg FILE_SWITCH 1
    # 重要：PROC_SWITCH 启动时必须为 0。这样 gRPC UpdateConfig(false→true) 才会触发
    # netlink 0x702，把内核的 is_proc_start_enable() 打开；否则进程规则永远不会被检查。
    set_cfg PROC_SWITCH 0
    set_cfg FILE_PROTECT "$WANT_FILE_PROT"
    set_cfg PROC_PROTECT "$WANT_PROC_PROT"
    set_cfg TAMPER_DIR_GUARD 1
    set_cfg EXTORTION_SWITCH 0
    set_cfg EXTORTION_PROTECT 0
    set_cfg SELF_PROTECT_SWITCH 0

    log "config: mode=$phase startup(file_switch=1 proc_switch=0 file_protect=$WANT_FILE_PROT proc_protect=$WANT_PROC_PROT) desired(proc_switch=$WANT_PROC_SW)"
}

compute_defense_switch() {
    local fs ps fp pp es ep v=0 flag=0
    fs="$WANT_FILE_SW"; ps="$WANT_PROC_SW"; fp="$WANT_FILE_PROT"; pp="$WANT_PROC_PROT"
    es="$WANT_EXT_SW"; ep="$WANT_EXT_PROT"
    [ "$fs" = 1 ] && v=$((v | 0x100))
    [ "$ps" = 1 ] && v=$((v | 0x200))
    [ "$fp" = 1 ] && v=$((v | 0x20))
    [ "$pp" = 1 ] && v=$((v | 0x40))
    [ "$es" = 1 ] && v=$((v | 0x80))
    [ "$ep" = 1 ] && v=$((v | 0x10))
    if [ "$fs" = 1 ] || [ "$es" = 1 ]; then flag=$((flag | 2)); fi
    [ "$ps" = 1 ] && flag=$((flag | 1))
    echo $((v | flag))
}

bool_json() { [ "$1" = "1" ] && echo true || echo false; }

wait_grpc() {
    local i
    command -v grpcurl >/dev/null 2>&1 || return 1
    [ -d "$PROTO_DIR" ] || return 1
    for i in $(seq 1 40); do
        if grpcurl -plaintext -import-path "$PROTO_DIR" -proto common.proto -proto config.proto \
            -d '{}' -connect-timeout 1 -max-time 2 "$GRPC_ADDR" config.ConfigService/GetConfig >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    return 1
}

# 由 MagicArmor_0 进程写 defense_switch（gRPC UpdateConfig -> apply_config_diff），
# 这样内核里的 root_pid 是 MagicArmor_0 的 pid，而不是测试脚本的 pid。
# 否则 match_task_family() 会把脚本的所有子进程当成“自己人”跳过，表现为 0 命中。
apply_switches_grpc() {
    local fs ps fp pp es ep payload out
    fs="$WANT_FILE_SW"; ps="$WANT_PROC_SW"; fp="$WANT_FILE_PROT"; pp="$WANT_PROC_PROT"
    es="$WANT_EXT_SW"; ep="$WANT_EXT_PROT"
    payload=$(printf '{"fileSwitch":%s,"procSwitch":%s,"fileProtect":%s,"procProtect":%s,"extortionSwitch":%s,"extortionProtect":%s}' \
        "$(bool_json "$fs")" "$(bool_json "$ps")" "$(bool_json "$fp")" "$(bool_json "$pp")" "$(bool_json "$es")" "$(bool_json "$ep")")
    command -v grpcurl >/dev/null 2>&1 || { log "WARN: 未找到 grpcurl"; return 2; }
    [ -d "$PROTO_DIR" ] || { log "WARN: 找不到 proto 目录 $PROTO_DIR"; return 2; }
    log "gRPC UpdateConfig: $payload"
    out=$(grpcurl -plaintext -import-path "$PROTO_DIR" -proto common.proto -proto config.proto \
        -d "$payload" -connect-timeout 3 -max-time 8 "$GRPC_ADDR" config.ConfigService/UpdateConfig 2>&1) || {
        log "WARN: gRPC UpdateConfig 失败: $out"
        return 1
    }
    log "gRPC UpdateConfig => $out"
    printf '%s\n' "$out" | grep -q '"success": true' || return 1
    return 0
}

start_defense_switch_fallback() {
    local v
    [ -x "$BINDIR/ds_set" ] || return 1
    v=$(compute_defense_switch)
    log "gRPC 不可用，使用 ds_set 辅助进程写 defense_switch=$v（root_pid=辅助进程 pid）"
    "$BINDIR/ds_set" "$v" 3600 >>"$WORK/ds_set.log" 2>&1 &
    DS_PID=$!
    sleep 1
    kill -0 "$DS_PID" 2>/dev/null || { log "ERROR: ds_set 已退出"; return 1; }
    return 0
}

stop_defense_switch_fallback() {
    if [ -n "$DS_PID" ] && kill -0 "$DS_PID" 2>/dev/null; then
        kill -9 "$DS_PID" >/dev/null 2>&1 || true
    fi
    DS_PID=""
}

ensure_driver_protection() {
    local sw
    wait_grpc || log "WARN: gRPC 服务 40s 内不可用，尝试 fallback"
    if apply_switches_grpc; then
        sleep 1
    else
        start_defense_switch_fallback || { log "ERROR: 无法下发 defense_switch"; return 1; }
        sleep 1
    fi
    sw=$(cat /sys/osec/defense/switch 2>/dev/null | tr -d '[:space:]')
    log "defense_enable(/sys/osec/defense/switch)=${sw:-?}"
    [ "$sw" = "1" ] || log "WARN: defense_enable 不是 1，hook 可能未生效"
    return 0
}

patch_policies() {
    python3 - "$SCOPE" "$DBDIR" "$PROT_DIR" "$DEEP_FILE" "$PROC_HASH" <<'PY_EOF'
import json, sqlite3, sys, time
scope, dbdir, prot_dir, deep_file, proc_hash = sys.argv[1:6]

rules = [
    {"id": 0, "dir": prot_dir, "protect_rw": 31, "type": 1, "is_extend": 1,
     "include_file": "", "protect_file": "", "is_white": "", "white_hash": ""},
    {"id": 0, "dir": deep_file, "protect_rw": 31, "type": 2, "is_extend": 0,
     "include_file": "", "protect_file": "", "is_white": "", "white_hash": ""},
]

def ensure_meta(con):
    con.execute("""create table if not exists policy_meta(
        table_name text primary key, version integer not null, updated_at integer not null)""")

def bump(con, table):
    cur = con.execute("update policy_meta set version=version+1, updated_at=? where table_name=?",
                      (int(time.time()), table))
    if cur.rowcount == 0:
        con.execute("insert into policy_meta(table_name,version,updated_at) values(?,?,?)",
                    (table, 1, int(time.time())))

# 无论测哪个范围，都清掉 gRPC 本地表，避免旧规则/旧进程策略混入
for dbname, table in (("dir_policy.db", "dir_policy_local"),
                      ("process_policy.db", "process_policy_local")):
    try:
        c = sqlite3.connect(dbdir + "/" + dbname, timeout=10)
        try:
            c.execute("delete from " + table)
            c.commit()
        finally:
            c.close()
    except Exception:
        pass

if scope in ("file", "full"):
    con = sqlite3.connect(dbdir + "/dir_policy.db", timeout=10)
    ensure_meta(con)
    payload = json.dumps(rules, separators=(",", ":"))
    cur = con.execute("update dir_policy set json=? where id=1", (payload,))
    if cur.rowcount == 0:
        con.execute("insert into dir_policy(id,json) values(1,?)", (payload,))
    bump(con, "dir_policy")
    con.commit(); con.close()
    print("PATCH dir_policy rules=%d" % len(rules))

if scope in ("proc", "full"):
    con = sqlite3.connect(dbdir + "/process_policy.db", timeout=10)
    ensure_meta(con)
    con.execute("insert or replace into process_policy(hash,is_white) values(?,0)", (proc_hash,))
    bump(con, "process_policy")
    con.commit(); con.close()
    print("PATCH process_policy black_hash=" + proc_hash)
PY_EOF
}

alert_max_id() {
    python3 - "$ALERT_DB" <<'PY_EOF' 2>/dev/null || echo -1
import sqlite3, sys
try:
    con = sqlite3.connect(sys.argv[1], timeout=3)
    print(con.execute("select coalesce(max(id),0) from alert_log").fetchone()[0])
    con.close()
except Exception:
    print(-1)
PY_EOF
}

alert_matched() {
    local before="$1"
    python3 - "$ALERT_DB" "$before" "$PROT_DIR" "$DEEP_BASE" "$PROC_BIN" "$PROC_HASH" <<'PY_EOF' 2>/dev/null || echo -1
import sqlite3, sys
db, before, prot_dir, deep_base, proc_bin, proc_hash = sys.argv[1:7]
try:
    con = sqlite3.connect(db, timeout=3)
    row = con.execute(
        "select count(*) from alert_log where id>? and ("
        "instr(path,?)>0 or instr(path,?)>0 or instr(path,?)>0 or identifier=?)",
        (int(before), prot_dir, deep_base, proc_bin, proc_hash)).fetchone()
    print(row[0])
    con.close()
except Exception:
    print(-1)
PY_EOF
}

log_lines() {
    if [ -f "$BACKEND_LOG" ]; then wc -l < "$BACKEND_LOG" | tr -d ' '; else echo 0; fi
}

new_log() { tail -n +$((LOG_OFFSET + 1)) "$BACKEND_LOG" 2>/dev/null; }

build_helpers() {
    cat > "$WORK/filestress.c" <<'C_EOF'
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
static double now_ns(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1e9+t.tv_nsec;}
int main(int argc,char**argv){
    if(argc<4){fprintf(stderr,"usage: %s create|rename|ancestor path iters\n",argv[0]);return 2;}
    const char *mode=argv[1],*path=argv[2]; long it=atol(argv[3]);
    char a[4096],b[4096];
    long ok=0,blocked=0,other=0;
    double t0=now_ns();
    if(strcmp(mode,"create")==0){
        snprintf(a,sizeof(a),"%s/stress_new.dat",path);
        for(long i=0;i<it;i++){
            int fd=open(a,O_CREAT|O_WRONLY|O_TRUNC,0644);
            if(fd>=0){ if(write(fd,"x",1)!=1){} close(fd); unlink(a); ok++; }
            else if(errno==EACCES||errno==EPERM){ blocked++; }
            else { other++; }
        }
    } else if(strcmp(mode,"rename")==0){
        snprintf(a,sizeof(a),"%s/stress.dat",path); snprintf(b,sizeof(b),"%s/stress_alt.dat",path);
        for(long i=0;i<it;i++){
            if(rename(a,b)==0){ ok++; if(rename(b,a)!=0){ other++; } }
            else if(errno==EACCES||errno==EPERM){ blocked++; }
            else { other++; int fd=open(a,O_CREAT|O_WRONLY|O_TRUNC,0644); if(fd>=0)close(fd); }
        }
    } else {
        snprintf(a,sizeof(a),"%s",path); snprintf(b,sizeof(b),"%s_moved",path);
        for(long i=0;i<it;i++){
            if(rename(a,b)==0){ ok++; if(rename(b,a)!=0){ other++; } }
            else if(errno==EACCES||errno==EPERM){ blocked++; }
            else { other++; }
        }
    }
    double t1=now_ns();
    printf("WORK %s ok=%ld blocked=%ld other=%ld ns=%.1f\n",mode,ok,blocked,other,(t1-t0)/it);
    return 0;
}
C_EOF

    cat > "$WORK/procstress.c" <<'C_EOF'
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <sys/wait.h>
static double now_ns(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1e9+t.tv_nsec;}
int main(int argc,char**argv){
    if(argc<3){fprintf(stderr,"usage: %s bin iters\n",argv[0]);return 2;}
    const char *bin=argv[1]; long it=atol(argv[2]);
    long ok=0,blocked=0,other=0;
    double t0=now_ns();
    for(long i=0;i<it;i++){
        pid_t p=fork();
        if(p==0){ execl(bin,bin,(char*)NULL); _exit(127); }
        if(p<0){ other++; continue; }
        int st=0; if(waitpid(p,&st,0)<0){ other++; continue; }
        if(WIFEXITED(st)&&WEXITSTATUS(st)==0) ok++;
        else blocked++;
    }
    double t1=now_ns();
    printf("PROC ok=%ld blocked=%ld other=%ld ns=%.1f\n",ok,blocked,other,(t1-t0)/it);
    return 0;
}
C_EOF

    cat > "$WORK/proc_test.c" <<'C_EOF'
#include <unistd.h>
int main(void){ usleep(50000); return 0; }
C_EOF

    cat > "$WORK/ds_set.c" <<'C_EOF'
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    int fd = open("/proc/osec/defense_switch", O_WRONLY);
    if (fd < 0) return 3;
    char buf[64];
    int n = snprintf(buf, sizeof(buf), "defense_switch %s\n", argv[1]);
    if (write(fd, buf, n) != n) { close(fd); return 4; }
    close(fd);
    sleep(argc >= 3 ? atoi(argv[2]) : 0);
    return 0;
}
C_EOF

    gcc -O2 -o "$BINDIR/filestress" "$WORK/filestress.c" || die "filestress 编译失败"
    gcc -O2 -o "$BINDIR/procstress" "$WORK/procstress.c" || die "procstress 编译失败"
    gcc -O2 -o "$PROC_BIN" "$WORK/proc_test.c" || die "proc_test 编译失败"
    gcc -O2 -o "$BINDIR/ds_set" "$WORK/ds_set.c" || die "ds_set 编译失败"
    chmod 755 "$BINDIR/filestress" "$BINDIR/procstress" "$BINDIR/ds_set" "$PROC_BIN" "$BINDIR" "$WORK"
    PROC_HASH="$(md5sum "$PROC_BIN" | awk '{print $1}')"
    log "test_proc=$PROC_BIN md5=$PROC_HASH"
}

build_fixtures() {
    mkdir -p "$PROT_DIR" "$DEEP_BASE/c" || die "创建测试目录失败"
    : > "$PROT_DIR/stress.dat"
    : > "$DEEP_FILE"
    chown -R "$RUN_USER" "$FIXDIR" 2>/dev/null || true
    chmod 755 "$WORK" "$FIXDIR" "$PROT_DIR" "$DEEP_BASE" "$DEEP_BASE/c" 2>/dev/null || true
    log "fixtures: dir=$PROT_DIR exact_file=$DEEP_FILE ancestor=$DEEP_BASE"
}

repair_ancestor() {
    if [ ! -e "$DEEP_BASE" ] && [ -e "${DEEP_BASE}_moved" ]; then
        mv "${DEEP_BASE}_moved" "$DEEP_BASE" 2>/dev/null || true
    fi
}

start_backend() {
    local phase="$1" i live
    LOG_OFFSET=$(log_lines)
    : > "$WORK/backend_$phase.stdout"
    ( cd "$BACKEND_CWD" && exec setsid "$BACKEND_BIN" >>"$WORK/backend_$phase.stdout" 2>&1 < /dev/null ) &
    BACKEND_PID=$!
    for i in $(seq 1 60); do
        if [ -n "$BACKEND_PID" ] && [ "$(ps -p "$BACKEND_PID" -o comm= 2>/dev/null | tr -d ' ')" = "MagicArmor_0" ]; then
            return 0
        fi
        live=$(backend_live_pid)
        if [ -n "$live" ]; then
            BACKEND_PID="$live"
            return 0
        fi
        sleep 0.25
    done
    log "ERROR: 后端 15s 内未启动"
    tail -n 20 "$WORK/backend_$phase.stdout" 2>/dev/null | while IFS= read -r l; do log "  $l"; done
    return 1
}

wait_phase() {
    local phase="$1" need_file=0 deadline=$((SECONDS + 180)) nl
    case "$SCOPE" in file|full) need_file=1;; esac
    while [ "$SECONDS" -lt "$deadline" ]; do
        if ! kill -0 "$BACKEND_PID" 2>/dev/null; then
            log "ERROR: 后端进程已退出"
            tail -n 40 "$WORK/backend_$phase.stdout" 2>/dev/null | while IFS= read -r l; do log "  $l"; done
            return 1
        fi
        nl=$(new_log)
        if [ "$phase" = "driver" ]; then
            if printf '%s\n' "$nl" | grep -q 'fallback 到 eBPF'; then
                log "ERROR: driver 加载失败并 fallback 到 eBPF（测试会变成 eBPF 结果）"
                printf '%s\n' "$nl" | grep -E '驱动|fallback|refcnt' | tail -n 12 | while IFS= read -r l; do log "  $l"; done
                return 1
            fi
            if printf '%s\n' "$nl" | grep -q '驱动加载成功'; then
                if [ "$need_file" = 1 ]; then
                    if printf '%s\n' "$nl" | grep -qF "key=$PROT_DIR"; then sleep 1; return 0; fi
                else
                    sleep 3; return 0
                fi
            fi
        else
            if printf '%s\n' "$nl" | grep -q '所有 eBPF 程序挂载完毕'; then
                if [ "$need_file" = 1 ]; then
                    if printf '%s\n' "$nl" | grep -q 'DPI commit'; then sleep 2; return 0; fi
                else
                    sleep 3; return 0
                fi
            fi
            if printf '%s\n' "$nl" | grep -qE '能力检测失败|EbpfBackend 创建失败|eBPF 初始化失败'; then
                log "ERROR: eBPF 初始化失败"
                printf '%s\n' "$nl" | tail -n 12 | while IFS= read -r l; do log "  $l"; done
                return 1
            fi
        fi
        sleep 1
    done
    log "WARN: 180s 内未确认策略下发"
    new_log | tail -n 30 | while IFS= read -r l; do log "  $l"; done
    return 1
}

field() {
    local text="$1" key="$2"
    printf '%s\n' "$text" | awk -v k="$key" '{for(i=1;i<=NF;i++){split($i,a,"="); if(a[1]==k){print a[2]; exit}}}'
}

run_probe() {
    local kind="$1" path="$2" out
    out=$(run_user "$BINDIR/filestress" "$kind" "$path" 1 2>&1) || true
    printf '%s\n' "$out"
}

run_probe_proc() {
    local out
    out=$(run_user "$BINDIR/procstress" "$PROC_BIN" 1 2>&1) || true
    printf '%s\n' "$out"
}

check_probe_result() {
    # $1=mode $2=protect|monitor $3=blocked $4=ok
    local mode="$1" expect="$2" blocked="$3" ok="$4"
    if [ "$expect" = "protect" ]; then
        [ "${blocked:-0}" -ge 1 ] 2>/dev/null
    else
        [ "${ok:-0}" -ge 1 ] 2>/dev/null
    fi
}

sanity_check() {
    local phase="$1" tries=5 i pass file_ok proc_ok c_out r_out a_out p_out
    local c_b c_o r_b r_o a_b a_o p_b p_o matched
    local alert0; alert0=$(alert_max_id)
    file_ok=1; proc_ok=1
    for i in $(seq 1 "$tries"); do
        file_ok=1; proc_ok=1
        c_out=""; r_out=""; a_out=""; p_out=""
        if [ "$SCOPE" != "proc" ]; then
            c_out=$(run_probe create "$PROT_DIR"); repair_ancestor
            r_out=$(run_probe rename "$PROT_DIR"); repair_ancestor
            a_out=$(run_probe ancestor "$DEEP_BASE"); repair_ancestor
            c_b=$(field "$c_out" blocked); c_o=$(field "$c_out" ok)
            r_b=$(field "$r_out" blocked); r_o=$(field "$r_out" ok)
            a_b=$(field "$a_out" blocked); a_o=$(field "$a_out" ok)
            check_probe_result "$phase" "$TEST_MODE" "${c_b:-0}" "${c_o:-0}" || file_ok=0
            check_probe_result "$phase" "$TEST_MODE" "${r_b:-0}" "${r_o:-0}" || file_ok=0
            if check_probe_result "$phase" "$TEST_MODE" "${a_b:-0}" "${a_o:-0}"; then
                if [ "$phase" = "driver" ]; then ANCESTOR_DRIVER="hit"; else ANCESTOR_EBPF="hit"; fi
            else
                if [ "$phase" = "driver" ]; then ANCESTOR_DRIVER="miss"; else ANCESTOR_EBPF="miss"; fi
            fi
        fi
        if [ "$SCOPE" != "file" ]; then
            p_out=$(run_probe_proc)
            p_b=$(field "$p_out" blocked); p_o=$(field "$p_out" ok)
            check_probe_result "$phase" "$TEST_MODE" "${p_b:-0}" "${p_o:-0}" || proc_ok=0
        fi
        if [ "$TEST_MODE" = "monitor" ]; then sleep 5; else sleep 2; fi
        matched=$(alert_matched "$alert0")
        [ "$matched" -ge 0 ] 2>/dev/null || matched=-1

        # full 范围以文件命中为准：driver 的 lsm-hook 模式没有 exec LSM 钩子，
        # 进程黑名单只能异步 kill，瞬时进程可能在 kill 前就退出，故 proc 只作参考。
        if [ "$SCOPE" = "full" ]; then
            pass=$file_ok
            [ "$proc_ok" = 0 ] && log "WARN: process probe 未命中（driver lsm-hook 无 exec LSM 钩子；eBPF 阶段已关闭默认拒绝的进程保护。full 仍按文件命中判定）"
        elif [ "$SCOPE" = "file" ]; then
            pass=$file_ok
        else
            pass=$proc_ok
        fi
        if [ "$TEST_MODE" = "monitor" ] && [ "$matched" -le 0 ] 2>/dev/null; then
            pass=0
        fi
        log "sanity#$i file(create ok=$(field "$c_out" ok),blk=$(field "$c_out" blocked); rename ok=$(field "$r_out" ok),blk=$(field "$r_out" blocked); ancestor ok=$(field "$a_out" ok),blk=$(field "$a_out" blocked)) proc(ok=$(field "$p_out" ok),blk=$(field "$p_out" blocked)) matched_alert=$matched pass=$pass"
        if [ "$pass" = 1 ]; then
            if [ "$SCOPE" = "file" ]; then
                if [ "$phase" = "driver" ]; then PROC_HIT_DRIVER="skip"; else PROC_HIT_EBPF="skip"; fi
            elif [ "$phase" = "driver" ]; then
                PROC_HIT_DRIVER=$([ "$proc_ok" = 1 ] && echo hit || echo miss)
            else
                PROC_HIT_EBPF=$([ "$proc_ok" = 1 ] && echo hit || echo miss)
            fi
            log "sanity PASS（规则已真正命中）"
            return 0
        fi
        # 不要重置 alert0：driver 的告警可能是异步/批量上报的，
        # 重置会把迟到的告警算进新的基线，导致 monitor 永远看不到增量。
        sleep 1
    done
    if [ "$SCOPE" = "file" ]; then
        if [ "$phase" = "driver" ]; then PROC_HIT_DRIVER="skip"; else PROC_HIT_EBPF="skip"; fi
    elif [ "$phase" = "driver" ]; then
        PROC_HIT_DRIVER=$([ "$proc_ok" = 1 ] && echo hit || echo miss)
    else
        PROC_HIT_EBPF=$([ "$proc_ok" = 1 ] && echo hit || echo miss)
    fi
    log "ERROR: $tries 次 sanity probe 仍未命中"
    log "  诊断: mode=$(current_mode) module=$(module_loaded && echo yes || echo no) proc_osec=$([ -d /proc/osec ] && echo yes || echo no) defense=$([ -r /sys/osec/defense/switch ] && cat /sys/osec/defense/switch 2>/dev/null | tr -d '[:space:]' || echo NA)"
    new_log | tail -n 40 | while IFS= read -r l; do log "  $l"; done
    return 1
}

run_workloads() {
    local phase="$1" res="$WORK/results_$phase.txt" before after matched
    : > "$res"
    before=$(alert_max_id)
    if [ "$SCOPE" != "proc" ]; then
        log "-- file: create/write in $PROT_DIR"
        run_user "$BINDIR/filestress" create "$PROT_DIR" "$OPS" 2>&1 | tee -a "$res" "$OUT"
        log "-- file: rename in $PROT_DIR"
        run_user "$BINDIR/filestress" rename "$PROT_DIR" "$OPS" 2>&1 | tee -a "$res" "$OUT"
        log "-- file: move ancestor $DEEP_BASE"
        run_user "$BINDIR/filestress" ancestor "$DEEP_BASE" "$OPS" 2>&1 | tee -a "$res" "$OUT"
        repair_ancestor
    fi
    if [ "$SCOPE" != "file" ]; then
        log "-- process: exec blacklisted test binary"
        run_user "$BINDIR/procstress" "$PROC_BIN" "$PROC_OPS" 2>&1 | tee -a "$res" "$OUT"
    fi
    sleep 2
    after=$(alert_max_id)
    matched=$(alert_matched "$before")
    log "alert: max_id $before -> $after, matched_new=$matched"
    echo "ALERT before=$before after=$after matched=$matched" >> "$res"
}

stop_backend() {
    local p="${BACKEND_PID:-}" i
    if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
        # 正常收尾用 TERM，让 eBPF 后端执行 shutdown() 卸载 BPF 程序
        kill -TERM "$p" >/dev/null 2>&1 || true
        for i in $(seq 1 20); do kill -0 "$p" 2>/dev/null || break; sleep 0.5; done
    fi
    if [ -n "$(backend_live_pid)" ]; then
        pkill -TERM -x MagicArmor_0 >/dev/null 2>&1 || true
        for i in $(seq 1 10); do [ -z "$(backend_live_pid)" ] && break; sleep 0.5; done
    fi
    pkill -9 -x MagicArmor_0 >/dev/null 2>&1 || true
    for i in $(seq 1 20); do
        [ -z "$(backend_live_pid)" ] && break
        sleep 0.5
    done
    sleep 1
    BACKEND_PID=""
}

destructive_test() {
    section "破坏性测试：killall -9 MagicArmor_0 后检查 osec_base 引用计数"
    local before pid after loaded i
    before=$(module_refcnt)
    pid=$(backend_live_pid)
    log "kill 前: pid=${pid:-none} refcnt=$before"
    if [ -z "$pid" ]; then
        log "ERROR: 后端不在运行，无法执行破坏性测试"
        DESTRUCTIVE_RESULT="fail"; FAIL=1; return 1
    fi
    if command -v killall >/dev/null 2>&1; then
        killall -9 MagicArmor_0 >/dev/null 2>&1 || true
    else
        kill -9 "$pid" >/dev/null 2>&1 || true
    fi
    for i in $(seq 1 40); do
        [ -z "$(backend_live_pid)" ] && break
        sleep 0.5
    done
    sleep 2
    for i in $(seq 1 20); do
        after=$(module_refcnt)
        [ "$after" = "0" ] && break
        [ "$after" = "-1" ] && break
        sleep 0.5
    done
    loaded="no"; module_loaded && loaded="yes"
    after=$(module_refcnt)
    log "kill 后: loaded=$loaded refcnt=$after"
    if [ "$loaded" = "no" ]; then
        log "结果: PASS（osec_base 已不在内核中）"
        DESTRUCTIVE_RESULT="pass"; return 0
    fi
    if [ "$after" = "0" ]; then
        if rmmod osec_base >/dev/null 2>&1; then
            log "结果: PASS（refcnt=0，rmmod 成功）"
            DESTRUCTIVE_RESULT="pass"; return 0
        fi
        log "结果: FAIL（refcnt=0 但 rmmod 失败）"
        DESTRUCTIVE_RESULT="fail"; FAIL=1; return 1
    fi
    log "结果: FAIL —— MagicArmor_0 已退出，但 osec_base refcnt=$after（应为 0）"
    log "持有 osec 文件的进程（正常应为 none）:"
    osec_fd_holders | while IFS= read -r l; do log "  $l"; done
    log "lsmod: $(lsmod | awk '$1=="osec_base"{print}')"
    log "dmesg tail:"
    dmesg 2>/dev/null | tail -n 15 | while IFS= read -r l; do log "  $l"; done
    DESTRUCTIVE_RESULT="fail"; FAIL=1
    return 1
}

ebpf_supported() {
    local kv major minor rest
    kv="$(uname -r)"
    major="${kv%%.*}"
    rest="${kv#*.}"
    minor="${rest%%.*}"
    if [ "${major:-0}" -lt 5 ] 2>/dev/null; then return 1; fi
    if [ "$major" = "5" ] && [ "${minor:-0}" -lt 8 ] 2>/dev/null; then return 1; fi
    [ -e /sys/kernel/btf/vmlinux ] || return 1
    [ -r /sys/kernel/security/lsm ] || return 1
    tr ',' '\n' < /sys/kernel/security/lsm | grep -qx 'bpf' || return 1
    [ -d /sys/fs/bpf ] || return 1
    [ -f "$EBPF_DIR/file_agent.bpf.o" ] || return 1
    return 0
}

run_phase() {
    local phase="$1" hit="no"
    section "phase: $phase"
    if ! stop_services; then
        log "ERROR: 无法停止现有后端，跳过 $phase"
        FAIL=1
        return 1
    fi
    if [ "$phase" = "driver" ]; then
        if ! unload_driver 1; then
            log "ERROR: osec_base 卸载失败（refcnt=$(module_refcnt)），跳过 driver"
            FAIL=1
            return 1
        fi
        # 让后端真正尝试加载驱动，而不是被历史失败计数直接跳过
        rm -f /opt/osec/driver_fail_count 2>/dev/null || true
    else
        if module_loaded; then
            if ! unload_driver 1; then
                log "ERROR: 驱动残留且无法卸载，跳过 eBPF（避免驱动规则叠加影响结果）"
                FAIL=1
                return 1
            fi
        fi
    fi

    prepare_phase_config "$phase"
    if ! patch_policies; then
        log "ERROR: 写测试策略失败"
        FAIL=1
        return 1
    fi
    if ! start_backend "$phase"; then
        FAIL=1
        return 1
    fi
    if ! wait_phase "$phase"; then
        FAIL=1
        stop_backend
        return 1
    fi
    new_log > "$WORK/phase_$phase.log" 2>/dev/null || true

    if [ "$phase" = "driver" ]; then
        ensure_driver_protection || log "WARN: defense_switch 下发失败，sanity 可能不命中"
    else
        # eBPF 启动时已按 ini 写入 global_modes；这里再同步一次，防止启动早期策略未就绪
        if wait_grpc; then
            apply_switches_grpc || log "WARN: eBPF UpdateConfig 失败（启动配置仍应生效）"
        else
            log "WARN: eBPF gRPC 服务不可用，跳过运行时开关同步"
        fi
    fi

    if sanity_check "$phase"; then
        hit="yes"
    else
        FAIL=1
    fi
    case "$phase" in
        driver) HIT_DRIVER="$hit";;
        ebpf) HIT_EBPF="$hit";;
    esac

    run_workloads "$phase"

    if [ "$phase" = "driver" ] && [ "$SKIP_DESTRUCTIVE" -eq 0 ]; then
        destructive_test || true
    fi
    stop_backend
    stop_defense_switch_fallback
    return 0
}

get_ns() {
    local file="$1" tool="$2" kind="$3"
    [ -f "$file" ] || { echo "-"; return; }
    awk -v t="$tool" -v k="$kind" '
        (t=="WORK" && $1=="WORK" && $2==k) || (t=="PROC" && $1=="PROC") {
            for(i=1;i<=NF;i++){ if($i ~ /^ns=/){sub(/^ns=/,"",$i); print $i; exit} }
        }' "$file" | head -n1
}

get_cnt() {
    local file="$1" tool="$2" kind="$3" token="$4"
    [ -f "$file" ] || { echo "-"; return; }
    awk -v t="$tool" -v k="$kind" -v tok="$token" '
        (t=="WORK" && $1=="WORK" && $2==k) || (t=="PROC" && $1=="PROC") {
            for(i=1;i<=NF;i++){ split($i,a,"="); if(a[1]==tok){print a[2]; exit} }
        }' "$file" | head -n1
}

pct_diff() {
    local a="$1" b="$2"
    if [ "$a" = "-" ] || [ "$b" = "-" ] || [ -z "$a" ] || [ -z "$b" ]; then echo "-"; return; fi
    awk -v a="$a" -v b="$b" 'BEGIN{ if(a==0){print "n/a"} else {printf "%+.1f%%", (b-a)*100.0/a} }'
}

print_comparison() {
    section "driver vs eBPF 性能对比（ns/op，越小越好）"
    local dres="$WORK/results_driver.txt" eres="$WORK/results_ebpf.txt"
    local k d e delta
    for k in create rename ancestor; do
        d=$(get_ns "$dres" WORK "$k"); e=$(get_ns "$eres" WORK "$k")
        if [ "$k" = "ancestor" ] && { [ "$ANCESTOR_DRIVER" != "hit" ] || [ "$ANCESTOR_EBPF" != "hit" ]; }; then
            printf '%-16s driver=%-12s ebpf=%-12s diff=%s\n' "$k" "$d" "$e" "N/A (某一侧未拦截)" | tee -a "$OUT"
            continue
        fi
        delta=$(pct_diff "$d" "$e")
        printf '%-16s driver=%-12s ebpf=%-12s diff=%s\n' "$k" "$d" "$e" "$delta" | tee -a "$OUT"
    done
    d=$(get_ns "$dres" PROC x); e=$(get_ns "$eres" PROC x)
    if [ "$PROC_HIT_DRIVER" != "hit" ] || [ "$PROC_HIT_EBPF" != "hit" ]; then
        printf '%-16s driver=%-12s ebpf=%-12s diff=%s\n' "proc-exec" "$d" "$e" "N/A (未拦截，仅参考)" | tee -a "$OUT"
    else
        delta=$(pct_diff "$d" "$e")
        printf '%-16s driver=%-12s ebpf=%-12s diff=%s\n' "proc-exec" "$d" "$e" "$delta" | tee -a "$OUT"
    fi

    log ""
    log "命中统计："
    log "  driver: policy_hit=$HIT_DRIVER ancestor=$ANCESTOR_DRIVER proc=$PROC_HIT_DRIVER create_blocked=$(get_cnt "$dres" WORK create blocked) rename_blocked=$(get_cnt "$dres" WORK rename blocked) proc_blocked=$(get_cnt "$dres" PROC x blocked)"
    log "  ebpf  : policy_hit=$HIT_EBPF ancestor=$ANCESTOR_EBPF proc=$PROC_HIT_EBPF create_blocked=$(get_cnt "$eres" WORK create blocked) rename_blocked=$(get_cnt "$eres" WORK rename blocked) proc_blocked=$(get_cnt "$eres" PROC x blocked)"
    log "  破坏性测试: $DESTRUCTIVE_RESULT"
    log "  说明: protect 模式看 blocked>0；monitor 模式 blocked 应为 0，看 matched_new 告警增量。"
}

restore_env() {
    [ "$CLEANED" -eq 1 ] && return
    CLEANED=1
    section "cleanup: 恢复配置/DB 与后端"
    stop_services || true
    stop_defense_switch_fallback
    unload_driver 0 || true
    if [ "$BACKUP_DONE" -eq 1 ]; then
        restore_files
    fi
    rm -f "$PROC_BIN" >/dev/null 2>&1 || true
    rm -rf "$FIXDIR" >/dev/null 2>&1 || true

    if [ "$WAS_OSEC" -eq 1 ]; then
        systemctl start osec.service >/dev/null 2>&1 || log "WARN: 启动 osec.service 失败"
    elif [ "$ORIG_BACKEND_ALIVE" -eq 1 ]; then
        ( cd "$BACKEND_CWD" && exec setsid "$BACKEND_BIN" >>"$WORK/restore_backend.out" 2>&1 < /dev/null ) &
        sleep 2
    fi
    if [ "$WAS_AGENT" -eq 1 ]; then
        systemctl start agent_manager.service >/dev/null 2>&1 || log "WARN: 启动 agent_manager.service 失败"
    fi
    # 测试脚本会停掉后端；如果原环境没有 osec.service、agent_manager 也不会拉起后端，
    # 这里兜底启动一个，避免测试结束后机器处于无防护状态。
    if [ "$WAS_OSEC" -eq 0 ] && [ -z "$(backend_live_pid)" ]; then
        log "WARN: 清理后没有 MagicArmor_0，补启动一个后端"
        ( cd "$BACKEND_CWD" && exec setsid "$BACKEND_BIN" >>"$WORK/restore_backend.out" 2>&1 < /dev/null ) &
        sleep 2
    fi
    sleep 2
    if module_loaded && [ "$(module_refcnt)" != "0" ] && [ -z "$(backend_live_pid)" ]; then
        log "WARN: osec_base 仍在内核中且 refcnt=$(module_refcnt)，且没有存活的 MagicArmor_0，原 driver 模式可能被 fallback"
    fi
    log "restore: mode=$(current_mode) module=$(module_loaded && echo yes || echo no) backend=$(backend_live_pid) refcnt=$(module_refcnt)"
    if [ "$KEEP" -eq 0 ]; then
        rm -rf "$WORK"
    else
        log "临时目录保留: $WORK"
    fi
    chown "$RUN_USER" "$OUT" 2>/dev/null || true
}

check_prereqs() {
    command -v gcc >/dev/null 2>&1 || die "缺少 gcc"
    command -v python3 >/dev/null 2>&1 || die "缺少 python3"
    command -v md5sum >/dev/null 2>&1 || die "缺少 md5sum"
    command -v pgrep >/dev/null 2>&1 || die "缺少 pgrep"
    command -v systemctl >/dev/null 2>&1 || die "缺少 systemctl"
    [ -x "$BACKEND_BIN" ] || die "找不到后端: $BACKEND_BIN"
    [ -f "$NETINFO" ] || die "找不到配置: $NETINFO"
    [ -d "$DBDIR" ] || die "找不到 DB 目录: $DBDIR"
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --modes) MODES="$2"; shift 2;;
            --mode) TEST_MODE="$2"; shift 2;;
            --scope) SCOPE="$2"; shift 2;;
            --ops) OPS="$2"; shift 2;;
            --proc-ops) PROC_OPS="$2"; shift 2;;
            --out) OUT="$2"; shift 2;;
            --skip-destructive) SKIP_DESTRUCTIVE=1; shift;;
            --keep) KEEP=1; shift;;
            -h|--help) usage; exit 0;;
            *) echo "unknown arg: $1" >&2; usage; exit 2;;
        esac
    done
    case "$TEST_MODE" in protect|monitor) ;; *) echo "--mode 只能是 protect|monitor" >&2; exit 2;; esac
    case "$SCOPE" in full|file|proc) ;; *) echo "--scope 只能是 full|file|proc" >&2; exit 2;; esac
    case "$OPS" in ''|*[!0-9]*) echo "--ops 必须是数字" >&2; exit 2;; esac
    case "$PROC_OPS" in ''|*[!0-9]*) echo "--proc-ops 必须是数字" >&2; exit 2;; esac
    case ",$MODES," in
        *,driver,*|*,ebpf,*) ;;
        *) echo "--modes 只能是 driver/ebpf 逗号组合" >&2; exit 2;;
    esac
    case ",$MODES," in
        *,,*|,driver,ebpf,driver,*|,ebpf,driver,ebpf,*) ;;
    esac
}

main() {
    parse_args "$@"
    require_root
    check_prereqs

    mkdir -p "$BINDIR" "$FIXDIR" "$BACKUP" || die "创建临时目录失败"
    if [ -z "$OUT" ]; then
        OUT="$(pwd)/policy_stress_$(date +%Y%m%d_%H%M%S).txt"
    fi
    if ! : > "$OUT" 2>/dev/null; then
        OUT="${OUT%.txt}.log"
        : > "$OUT" || die "无法写报告: $OUT"
    fi

    ORIG_MODE="$(current_mode)"
    [ "$ORIG_MODE" = "ebpf" ] || ORIG_MODE="driver"
    systemctl is-active osec.service >/dev/null 2>&1 && WAS_OSEC=1
    systemctl is-active agent_manager.service >/dev/null 2>&1 && WAS_AGENT=1
    [ -n "$(backend_live_pid)" ] && ORIG_BACKEND_ALIVE=1

    trap restore_env EXIT INT TERM HUP

    log "OSEC 策略压力测试 v2"
    log "date=$(date '+%F %T') kernel=$(uname -r) run_user=$RUN_USER"
    log "original_mode=$ORIG_MODE was_osec=$WAS_OSEC was_agent_manager=$WAS_AGENT original_backend_alive=$ORIG_BACKEND_ALIVE"
    log "test: modes=$MODES mode=$TEST_MODE scope=$SCOPE ops=$OPS proc_ops=$PROC_OPS"
    if [ -f "/opt/osec/osec_base.ko-$(uname -r)" ]; then
        log "driver_obj=$(ls -l --time-style=long-iso "/opt/osec/osec_base.ko-$(uname -r)" 2>/dev/null | awk '{print $6,$7,$8}')"
    else
        log "WARN: /opt/osec/osec_base.ko-$(uname -r) 不存在，driver 模式可能加载失败"
    fi
    if [ -f "$EBPF_DIR/file_agent.bpf.o" ]; then
        log "ebpf_obj=$(ls -l --time-style=long-iso "$EBPF_DIR/file_agent.bpf.o" 2>/dev/null | awk '{print $6,$7,$8}')"
    fi

    stop_services || die "无法停止现有后端"
    unload_driver 1 || die "osec_base 卸载失败（refcnt=$(module_refcnt)），请先处理占用"
    backup_all || die "备份 net_info.ini/DB 失败"
    BACKUP_DONE=1
    build_helpers
    build_fixtures

    local plist="${MODES//,/ }" phase
    for phase in $plist; do
        if [ "$phase" = "ebpf" ]; then
            if ! ebpf_supported; then
                log "SKIP: 当前内核不满足 eBPF 条件（需要 >=5.8、BTF、BPF LSM、bpffs、$EBPF_DIR/*.o）"
                HIT_EBPF="skip"
                continue
            fi
            if [ "$SCOPE" = "proc" ]; then
                log "SKIP: eBPF 进程保护为默认拒绝，会拦截 runuser/seq 等测试 harness；请用 --scope file/full 对比文件性能"
                HIT_EBPF="skip"
                PROC_HIT_EBPF="skip"
                continue
            fi
        fi
        if [ "$phase" != "driver" ] && [ "$phase" != "ebpf" ]; then
            log "SKIP: 未知后端 $phase"
            continue
        fi
        run_phase "$phase" || true
    done

    print_comparison

    if [ "$HIT_DRIVER" = "no" ] || [ "$HIT_EBPF" = "no" ] || [ "$DESTRUCTIVE_RESULT" = "fail" ]; then
        FAIL=1
    fi
    log ""
    log "报告: $OUT"
    section "结论"
    if [ "$FAIL" -eq 0 ]; then
        log "PASS: 策略命中、driver/eBPF 测试与引用计数检查均正常"
    else
        log "FAIL: 存在未命中、后端启动失败或 osec_base 引用计数异常，见上方详情"
    fi
    restore_env
    exit "$FAIL"
}

# 允许被其他脚本 source（driver_refcount_stress.sh 复用本文件的函数）
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main "$@"
fi