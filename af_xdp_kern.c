// af_xdp_kern.c - Redirect all packets to AF_XDP socket
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <bpf/bpf_endian.h>

// Map for the AF_XDP socket - populated by user space
struct {
    __uint( type, BPF_MAP_TYPE_XSKMAP );
    __uint( max_entries, 64 );  // Max queue count
    __type( key, int );
    __type( value, int );
} xsks_map SEC( ".maps" );

SEC( "xdp" )
int xdp_redirect_xsk( struct xdp_md *ctx )
{
    void* data     = (void*)(long)ctx->data;
    void* data_end = (void*)(long)ctx->data_end;

    struct ethhdr* eth = data;
    if ( (void*)( eth + 1 ) > data_end )
    {
        return XDP_PASS;
    }

    // NOTE: pass non-IP (e.g. ARP) to kernel so it can handle MAC resolution
    if ( eth->h_proto != bpf_htons( ETH_P_IP ) )
    {
        return XDP_PASS;
    }

    // Try to redirect to the AF_XDP socket for this queue
    // If no socket is registered for this queue, pass to kernel
    return bpf_redirect_map( &xsks_map, ctx->rx_queue_index, XDP_PASS );
}

char _license[] SEC( "license" ) = "GPL";
