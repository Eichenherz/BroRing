// af_xdp_kern.c - Redirect all packets to AF_XDP socket
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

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
    int queue_id = ctx->rx_queue_index;

    // Try to redirect to the AF_XDP socket for this queue
    // If no socket is registered for this queue, pass to kernel
    return bpf_redirect_map( &xsks_map, queue_id, XDP_PASS );
}

char _license[] SEC( "license" ) = "GPL";