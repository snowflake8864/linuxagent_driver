#ifndef __DPI_RULES_TBL_H__
#define __DPI_RULES_TBL_H__
#include <linux/types.h>

#define DPI_RULE_NAME 32
#define DPI_RULES_MAX_COUNT 64

/* 规则第一条 pattern 为保护根路径时记录，用于目录 rename 的反向包含判断 */
#define DPI_RULE_ROOT_MAX 128
#define RULE_ROOT_F_ISNOT_EXTEND 0x01
#define RULE_ROOT_F_EXACT 0x02

typedef struct {
    char name[DPI_RULE_NAME];
    uint32_t action:4,
            type:4,
            level:4,
            isnot_extend:1,
            protect_rw:6,
			is_file:2;    
    int16_t rule_idx;    
    uint8_t tpnc;    
    //int32_t protect_rw;    
    uint32_t id;
    uint8_t ref;
    uint16_t root_len;      /* 保护根路径长度，0 表示该规则没有目录根 */
    uint8_t root_flags;     /* RULE_ROOT_F_* */
    char root[DPI_RULE_ROOT_MAX];
}rule_entry_t;

/* 目录 rename 命中的覆盖规则快照；在 RCU 内只拷贝该结构，
 * 进程 exe/md5 等可能睡眠的操作必须在锁外做。 */
struct dir_rule_hit {
    uint8_t type;           /* 1=勒索 2=防篡改 */
    uint8_t action;         /* 规则 action */
    uint8_t protect_rw;     /* 防篡改操作位图，bit3=rename */
    uint8_t tpnc;           /* 信任进程规则号，0 表示不可豁免 */
};

typedef struct dpi_rules{
    rule_entry_t *entrys;
	struct rw_semaphore rwsem;
	const char *proc_name;
	struct proc_dir_entry *proc_parent;
    uint32_t id; 
	unsigned long (*fn_get_edata)(const char *extra_str);
	void (*fn_show_edata)(unsigned long edata, char *buf);
	void (*fn_clear)(struct dpi_rules *rules);
    int (*fn_rules_parse)(struct dpi_rules *rules, char *cmd);
}dpi_rules_t;

rule_entry_t * get_rules_rcu_lock(void);

/* 收集所有“覆盖该目录 rename”的规则快照：
 * 1) path 是规则根路径的祖先（移动祖先目录会把整棵受保护子树带走）；
 * 2) 规则 action=3（含文件后缀过滤）时，path 位于规则根的保护范围内，
 *    目录 rename 不参与后缀过滤。
 * 返回写入 out 的条数，调用方保证 max <= DPI_RULES_MAX_COUNT。 */
int dpi_rules_collect_dir_hits(const char *path, size_t len,
                               struct dir_rule_hit *out, int max);

int dpi_rules_init(struct proc_dir_entry *proc_parent);
int dpi_rules_exit(struct proc_dir_entry *proc_parent);
#endif
