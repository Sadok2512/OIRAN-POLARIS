// SPDX-License-Identifier: GPL-2.0
// POLARIS X4a (chantier X, ordre #10 7316872544 §3) — programme XDP N3.
//
// Le GTP-U (xdp_n3_classify) est redirigé vers la socket AF_XDP de sa file
// de réception (carte `xsks`, remplie par le chargeur, lot X4b). Sans
// socket inscrite pour la file, `bpf_redirect_map` rend XDP_PASS : la trame
// suit le chemin du noyau. Tout le reste passe (XDP_PASS).
//
// ATTACHEMENT : interface miroir SEULEMENT (voir xdp_n3_classify.h). Le
// chargeur (X4b) et la configuration (X5) le font respecter.
//
// Compteurs `n3_stats` (X7) : [0] trames classées GTP-U, [1] trames passées.
//
// Autonome comme vtap.bpf.c : aucune dépendance libbpf-dev ni vmlinux.h.
//   clang -target bpf -O2 -g -Wall -Werror -c xdp_n3.bpf.c -o xdp_n3.bpf.o

typedef unsigned int __u32;
typedef unsigned long long __u64;

#include "xdp_n3_classify.h"

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_XSKMAP 17
#define XDP_PASS 2
#define XDP_N3_MAX_QUEUES 64

struct xdp_md {
	__u32 data;
	__u32 data_end;
	__u32 data_meta;
	__u32 ingress_ifindex;
	__u32 rx_queue_index;
	__u32 egress_ifindex;
};

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_redirect_map)(void *map, __u64 key, __u64 flags) = (void *)51;

struct {
	__uint(type, BPF_MAP_TYPE_XSKMAP);
	__uint(max_entries, XDP_N3_MAX_QUEUES);
	__type(key, __u32);
	__type(value, __u32);
} xsks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} n3_stats SEC(".maps");

static inline void xdp_n3_count(__u32 slot)
{
	__u64 *counter = bpf_map_lookup_elem(&n3_stats, &slot);

	if (counter)
		__sync_fetch_and_add(counter, 1);
}

SEC("xdp")
int xdp_n3(struct xdp_md *ctx)
{
	const unsigned char *data = (const unsigned char *)(long)ctx->data;
	const unsigned char *data_end = (const unsigned char *)(long)ctx->data_end;

	if (xdp_n3_classify(data, data_end) == XDP_N3_REDIRECT) {
		xdp_n3_count(0);
		return (int)bpf_redirect_map(&xsks, ctx->rx_queue_index, XDP_PASS);
	}
	xdp_n3_count(1);
	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
