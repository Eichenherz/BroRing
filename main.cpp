
#include "HtLib/ht_core_types.h"
#include "HtLib/ht_error.h"
#include "HtLib/ht_mem_arena.h"

#include <poll.h>
#include <net/if.h>
#include <sys/mman.h>
#include <sys/socket.h>

#include <linux/if_xdp.h>
#include <linux/if_link.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

// UMEM configuration
constexpr u32 UMEM_FRAME_SIZE       = 4096;
constexpr u32 UMEM_NUM_FRAMES       = 4096;
constexpr u32 UMEM_SIZE             = UMEM_FRAME_SIZE * UMEM_NUM_FRAMES;

// Ring sizes must be powers of 2
constexpr u32 RX_RING_SIZE          = 2048;
constexpr u32 TX_RING_SIZE          = 2048;
constexpr u32 FILL_RING_SIZE        = 4096;
constexpr u32 COMP_RING_SIZE        = 4096;

constexpr char XDP_PROGRAM_NAME[]   = "build/af_xdp_kern.o";

// NOTE: would redirect ker to our af_xdp
static void LoadAndAttachXdpProgram( const char* ifname, i32 xskFd, u32 queueId )
{
    bpf_object* obj = bpf_object__open_file( XDP_PROGRAM_NAME, 0 );
    HT_ASSERT( obj );

    HT_ASSERT( !bpf_object__load( obj ) );

    bpf_program* prog = bpf_object__find_program_by_name( obj, "xdp_redirect_xsk" );
    i32 progFd = bpf_program__fd( prog );

    HT_ASSERT( !bpf_xdp_attach( if_nametoindex( ifname ), progFd, XDP_FLAGS_UPDATE_IF_NOEXIST, 0 ) );

    bpf_map* map = bpf_object__find_map_by_name( obj, "xsks_map" );
    u32 key = queueId;
    u32 val = xskFd;
    HT_ASSERT( !bpf_map_update_elem( bpf_map__fd( map ), &key, &val, 0 ) );
}

template<typename T>
struct xdp_ring
{
    u32*            producer;
    u32*            consumer;
    T*              entries;
    u32             size;
};

template<typename T>
u32 XdpDrainRing( xdp_ring<T>* r, T* out, u32 max )
{
    u32 prod = __atomic_load_n( r->producer, __ATOMIC_ACQUIRE );
    u32 cons = *( r->consumer );
    u32 entryCount = std::min( prod - cons, max );
    for( u32 ei = 0; ei < entryCount; ei++ )
    {
        out[ ei ] = r->entries[ ( cons + ei ) & ( r->size - 1 ) ];
    }
    // ORDERING
    __atomic_store_n( r->consumer, cons + entryCount, __ATOMIC_RELEASE );
    return entryCount;
}

template<typename T>
void XdpProduceRing( xdp_ring<T>* r, T* in, u32 entryCount )
{
    u32 prod = *( r->producer );
    for( u32 ei = 0; ei < entryCount; ei++ )
    {
        r->entries[ ( prod + ei ) & ( r->size - 1 ) ] = in[ ei ];
    }
    // ORDERING
    __atomic_store_n( r->producer, prod + entryCount, __ATOMIC_RELEASE );
}

struct xdp_umem_socket 
{
    xdp_ring<xdp_desc>  rxRing;   
    xdp_ring<xdp_desc>  txRing;   
    xdp_ring<u64>       fillRing; 
    xdp_ring<u64>       compRing;
    void*               umemBuffer; 
    i32                 socketFileDesc;
    u32                 rxNumPackets;
};

static xdp_umem_socket CreateAfXdpSocket( virtual_arena* pVrtArena, const char* ifname, u32 queueId )
{
    i32 socketFileDesc = socket( AF_XDP, SOCK_RAW, 0 );
    HT_ASSERT( socketFileDesc >= 0 );

    void* umemBuffer = pVrtArena->Alloc( UMEM_SIZE, getpagesize() );
    HT_ASSERT( umemBuffer );

    xdp_umem_reg reg = {
        .addr       = ( u64 ) umemBuffer,
        .len        = UMEM_SIZE,
        .chunk_size = UMEM_FRAME_SIZE,
        .headroom   = 0,
    };
    HT_ASSERT( !setsockopt( socketFileDesc, SOL_XDP, XDP_UMEM_REG, &reg, sizeof( reg ) ) );

    // set ring sizes
    HT_ASSERT( !setsockopt( socketFileDesc, SOL_XDP, XDP_UMEM_FILL_RING, 
        &FILL_RING_SIZE, sizeof( u32 ) ) );
    HT_ASSERT( !setsockopt( socketFileDesc, SOL_XDP, XDP_UMEM_COMPLETION_RING, 
        &COMP_RING_SIZE, sizeof( u32 ) ) );
    HT_ASSERT( !setsockopt( socketFileDesc, SOL_XDP, XDP_RX_RING, &RX_RING_SIZE, sizeof( u32 ) ) );
    HT_ASSERT( !setsockopt( socketFileDesc, SOL_XDP, XDP_TX_RING, &TX_RING_SIZE, sizeof( u32 ) ) );

    // get ring layout from kernel
    xdp_mmap_offsets offsets;
    socklen_t optlen = sizeof( offsets );
    HT_ASSERT( !getsockopt( socketFileDesc, SOL_XDP, XDP_MMAP_OFFSETS, &offsets, &optlen ) );
    
    // FILL and COMP descriptors are u64 (just UMEM offsets)
    u64 fillMapSize = offsets.fr.desc + FILL_RING_SIZE * sizeof( u64 );
    u64 compMapSize = offsets.cr.desc + COMP_RING_SIZE * sizeof( u64 );

    // RX and TX descriptors are struct xdp_desc (addr + len + options)
    u64 rxMapSize   = offsets.rx.desc + RX_RING_SIZE * sizeof( xdp_desc );
    u64 txMapSize   = offsets.tx.desc + TX_RING_SIZE * sizeof( xdp_desc );
    
    constexpr u32 PROT = PROT_READ | PROT_WRITE;
    constexpr u32 MM_TYPE = MAP_SHARED | MAP_POPULATE;
    // NOTE: can be safely discarded since the OS will reclaim on exit
    void* fillMap = mmap( NULL, fillMapSize, PROT, MM_TYPE, socketFileDesc, XDP_UMEM_PGOFF_FILL_RING );
    HT_ASSERT( MAP_FAILED != fillMap );
    void* compMap = mmap( NULL, compMapSize, PROT, MM_TYPE,
        socketFileDesc, XDP_UMEM_PGOFF_COMPLETION_RING );
    HT_ASSERT( MAP_FAILED != compMap );
    void* rxMap   = mmap( NULL, rxMapSize, PROT, MM_TYPE, socketFileDesc, XDP_PGOFF_RX_RING );
    HT_ASSERT( MAP_FAILED != rxMap );
    void* txMap   = mmap( NULL, txMapSize, PROT, MM_TYPE, socketFileDesc, XDP_PGOFF_TX_RING );
    HT_ASSERT( MAP_FAILED != txMap );

    // FILL (we produce, kernel consumes)
    xdp_ring<u64> fillRing = {
        .producer = ( u32* )( ( u8* ) fillMap + offsets.fr.producer ),
        .consumer = ( u32* )( ( u8* ) fillMap + offsets.fr.consumer ),
        .entries  = ( u64* )( ( u8* ) fillMap + offsets.fr.desc ),
        .size     = FILL_RING_SIZE,
    };
    // pre-populate fill ring with frame offsets
    for ( u32 i = 0; i < FILL_RING_SIZE; i++ )
    {
        fillRing.entries[ i ] = ( u64 ) i * UMEM_FRAME_SIZE;
    }
    *fillRing.producer = FILL_RING_SIZE;

    // COMPLETION (kernel produces, we consume)
    xdp_ring<u64> compRing = {
        .producer = ( u32* )( ( u8* ) compMap + offsets.cr.producer ),
        .consumer = ( u32* )( ( u8* ) compMap + offsets.cr.consumer ),
        .entries  = ( u64* )( ( u8* ) compMap + offsets.cr.desc ),
        .size     = COMP_RING_SIZE,
    };

    // RX (kernel produces, we consume)
    xdp_ring<xdp_desc> rxRing = {
        .producer = ( u32* )( ( u8* ) rxMap + offsets.rx.producer ),
        .consumer = ( u32* )( ( u8* ) rxMap + offsets.rx.consumer ),
        .entries  = ( xdp_desc* )( ( u8* ) rxMap + offsets.rx.desc ),
        .size     = RX_RING_SIZE,
    };

    // TX (we produce, kernel consumes)
    xdp_ring<xdp_desc> txRing = {
        .producer = ( u32* )( ( u8* ) txMap + offsets.tx.producer ),
        .consumer = ( u32* )( ( u8* ) txMap + offsets.tx.consumer ),
        .entries  = ( xdp_desc* )( ( u8* ) txMap + offsets.tx.desc ),
        .size     = TX_RING_SIZE,
    };

    LoadAndAttachXdpProgram( ifname, socketFileDesc, queueId );

    sockaddr_xdp sxdp = {
        .sxdp_family    = AF_XDP,
        .sxdp_ifindex   = if_nametoindex( ifname ),
        .sxdp_queue_id  = queueId,
    };
    HT_ASSERT( !bind( socketFileDesc, ( sockaddr* ) &sxdp, sizeof( sxdp ) ) );

    return {
        .rxRing          = rxRing,
        .txRing          = txRing,
        .fillRing        = fillRing,
        .compRing        = compRing,
        .umemBuffer      = umemBuffer,
        .socketFileDesc  = socketFileDesc,
        .rxNumPackets    = 0,
    };
}

int main( int argc, char *argv[] )
{
    virtual_arena virtMem = { 1 * GB };
    if( argc < 2 ) 
    {
        fprintf( stderr, "Usage: %s <interface>\n", argv[ 0 ] );
        return 1;
    }

    const char* ifname = argv[ 1 ];
    xdp_umem_socket umemSkt = CreateAfXdpSocket( &virtMem, ifname, 0 );

    printf( "AF_XDP socket created on %s, entering receive loop\n", ifname );

    for( ;; )
    {
        // Wait for packets using poll
        pollfd fds = { .fd = umemSkt.socketFileDesc, .events = POLLIN };

        poll( &fds, 1, 1000 );
       
    }

    return 0;
}