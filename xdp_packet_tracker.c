// +build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP 0x0800

char __license[] SEC("license") = "Dual MIT/GPL";

struct packet_event {
    u32 src_ip;
    u32 dst_ip;
    u16 protocol;
    u32 packet_size;
    u16 src_port;
    u16 dst_port;
    u8 tcp_flags;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events SEC(".maps");

// Force emitting struct packet_event into the ELF.
const struct packet_event *unused __attribute__((unused));

// Counter map for packet statistics
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, u32);
	__type(value, u64);
	__uint(max_entries, 1);
} packet_counter SEC(".maps");

SEC("xdp")
int xdp_packet_tracker(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    // Parse Ethernet header
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    // Only process IPv4 packets
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    // Parse IP header
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    // Update packet counter
    u32 key = 0;
    u64 *counter = bpf_map_lookup_elem(&packet_counter, &key);
    if (counter) {
        __sync_fetch_and_add(counter, 1);
    }

    // Prepare event to send to userspace
    struct packet_event *e;
    e = bpf_ringbuf_reserve(&events, sizeof(struct packet_event), 0);
    if (!e)
        return XDP_PASS;

    e->src_ip = ip->saddr;
    e->dst_ip = ip->daddr;
    e->protocol = ip->protocol;
    e->packet_size = data_end - data;
    e->src_port = 0;
    e->dst_port = 0;
    e->tcp_flags = 0;

    // Parse TCP/UDP headers for port information
    if (ip->protocol == 6) { // TCP
        struct tcphdr *tcp = (void *)(ip + 1);
        if ((void *)(tcp + 1) > data_end) {
            bpf_ringbuf_discard(e, 0);
            return XDP_PASS;
        }
        e->src_port = bpf_ntohs(tcp->source);
        e->dst_port = bpf_ntohs(tcp->dest);

        // Extract TCP flags from the tcp header
        // TCP flags are in the 14th byte of the TCP header
        u8 flags = 0;
        if (tcp->fin) flags |= 0x01;
        if (tcp->syn) flags |= 0x02;
        if (tcp->rst) flags |= 0x04;
        if (tcp->psh) flags |= 0x08;
        if (tcp->ack) flags |= 0x10;
        if (tcp->urg) flags |= 0x20;
        e->tcp_flags = flags;
    } else if (ip->protocol == 17) { // UDP
        struct udphdr *udp = (void *)(ip + 1);
        if ((void *)(udp + 1) > data_end) {
            bpf_ringbuf_discard(e, 0);
            return XDP_PASS;
        }
        e->src_port = bpf_ntohs(udp->source);
        e->dst_port = bpf_ntohs(udp->dest);
    }

    bpf_ringbuf_submit(e, 0);

    // Allow packet to pass through
    return XDP_PASS;
}
