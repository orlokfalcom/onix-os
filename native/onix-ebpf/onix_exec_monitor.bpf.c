// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
/*
 * onix_exec_monitor.bpf.c - Agente eBPF CO-RE v2 para Telemetria SOC & Anti-Ransomware
 * Intercepta no kernel Linux:
 *   1. tracepoint/sched/sched_process_exec   (execucao de binarios)
 *   2. tracepoint/syscalls/sys_enter_connect (conexoes de saida / anti-C2)
 *   3. tracepoint/syscalls/sys_enter_unlinkat (remocao em massa / anti-ransomware)
 * Envia eventos compactos via BPF RingBuffer para o coletor Onix SOC / SigmaHQ.
 */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#define ONIX_EV_EXEC     1u
#define ONIX_EV_CONNECT  2u
#define ONIX_EV_UNLINK   3u

struct onix_exec_event {
    unsigned int event_type;
    unsigned int pid;
    unsigned int uid;
    char comm[32];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} onix_events SEC(".maps");

static __always_inline int onix_emit(unsigned int ev_type) {
    struct onix_exec_event *ev = bpf_ringbuf_reserve(&onix_events, sizeof(*ev), 0);
    if (!ev) {
        return 0;
    }
    unsigned long long pid_tgid = bpf_get_current_pid_tgid();
    unsigned long long uid_gid = bpf_get_current_uid_gid();
    ev->event_type = ev_type;
    ev->pid = (unsigned int)(pid_tgid >> 32);
    ev->uid = (unsigned int)(uid_gid & 0xFFFFFFFFu);
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_exec")
int onix_trace_exec(void *ctx) {
    (void)ctx;
    return onix_emit(ONIX_EV_EXEC);
}

SEC("tracepoint/syscalls/sys_enter_connect")
int onix_trace_connect(void *ctx) {
    (void)ctx;
    return onix_emit(ONIX_EV_CONNECT);
}

SEC("tracepoint/syscalls/sys_enter_unlinkat")
int onix_trace_unlink(void *ctx) {
    (void)ctx;
    return onix_emit(ONIX_EV_UNLINK);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
