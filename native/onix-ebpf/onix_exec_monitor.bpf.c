// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
/*
 * onix_exec_monitor.bpf.c - Agente eBPF CO-RE para Telemetria SOC em Tempo Real (P1 #7)
 * Intercepta execucao de processos (tracepoint/sched/sched_process_exec) no kernel Linux
 * e envia eventos compactos via BPF RingBuffer para o coletor Onix SOC / OpenTelemetry.
 */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct onix_exec_event {
    unsigned int pid;
    unsigned int uid;
    char comm[32];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} onix_events SEC(".maps");

SEC("tracepoint/sched/sched_process_exec")
int onix_trace_exec(void *ctx) {
    (void)ctx;
    struct onix_exec_event *ev = bpf_ringbuf_reserve(&onix_events, sizeof(*ev), 0);
    if (!ev) {
        return 0;
    }
    unsigned long long pid_tgid = bpf_get_current_pid_tgid();
    unsigned long long uid_gid = bpf_get_current_uid_gid();
    ev->pid = (unsigned int)(pid_tgid >> 32);
    ev->uid = (unsigned int)(uid_gid & 0xFFFFFFFFu);
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
