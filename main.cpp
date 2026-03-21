
#include "HtLib/ht_core_types.h"
#include "HtLib/ht_error.h"
#include "HtLib/ht_mem_arena.h"
#include "HtLib/Linux/linux_err.h"

#include <poll.h>
#include <net/if.h>
#include <sys/mman.h>
#include <sys/socket.h>

#include <linux/if_xdp.h>
#include <linux/if_link.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "af_xdp_kern.skel.h"

// UMEM configuration
constexpr u32 UMEM_FRAME_SIZE       = 2048;
constexpr u32 UMEM_NUM_FRAMES       = 4096;
constexpr u32 UMEM_SIZE             = UMEM_FRAME_SIZE * UMEM_NUM_FRAMES;

// Ring sizes must be powers of 2
constexpr u32 RX_RING_SIZE          = 2048;
constexpr u32 TX_RING_SIZE          = 2048;
constexpr u32 FILL_RING_SIZE        = 4096;
constexpr u32 COMP_RING_SIZE        = 4096;

// NOTE: would redirect ker to our af_xdp
static void LoadAndAttachXdpProgram( const char* ifname, i32 xskFd, u32 queueId )
{
    af_xdp_kern* skel = af_xdp_kern__open_and_load();
    HT_ASSERT( skel );

    i32 progFd = bpf_program__fd( skel->progs.xdp_redirect_xsk );
    HT_ASSERT( !bpf_xdp_attach( if_nametoindex( ifname ), progFd, 0, 0 ) );

    u32 key = queueId;
    u32 val = xskFd;
    HT_ASSERT( !bpf_map_update_elem( bpf_map__fd( skel->maps.xsks_map ), &key, &val, 0 ) );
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
u32 XdpRingDrainN( xdp_ring<T>* r, T* out, u32 max )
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
void XdpRingProduceN( xdp_ring<T>* r, T* in, u32 entryCount )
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
    u8*                 umemBuffer; 
    i32                 socketFileDesc;
    u32                 rxNumPackets;
};

static xdp_umem_socket CreateAfXdpSocket( virtual_arena* pVrtArena, const char* ifname, u32 queueId )
{
    i32 socketFileDesc = socket( AF_XDP, SOCK_RAW, 0 );
    LINUX_CHECK( socketFileDesc );

    void* umemBuffer = pVrtArena->Alloc( UMEM_SIZE, getpagesize() );
    HT_ASSERT( umemBuffer );

    xdp_umem_reg reg = {
        .addr       = ( u64 ) umemBuffer,
        .len        = UMEM_SIZE,
        .chunk_size = UMEM_FRAME_SIZE,
        .headroom   = 0,
    };
    LINUX_CHECK( setsockopt( socketFileDesc, SOL_XDP, XDP_UMEM_REG, &reg, sizeof( reg ) ) );

    // set ring sizes
    LINUX_CHECK( setsockopt( socketFileDesc, SOL_XDP, XDP_UMEM_FILL_RING, 
        &FILL_RING_SIZE, sizeof( u32 ) ) );
    LINUX_CHECK( setsockopt( socketFileDesc, SOL_XDP, XDP_UMEM_COMPLETION_RING, 
        &COMP_RING_SIZE, sizeof( u32 ) ) );
    LINUX_CHECK( setsockopt( socketFileDesc, SOL_XDP, XDP_RX_RING, &RX_RING_SIZE, sizeof( u32 ) ) );
    LINUX_CHECK( setsockopt( socketFileDesc, SOL_XDP, XDP_TX_RING, &TX_RING_SIZE, sizeof( u32 ) ) );

    // get ring layout from kernel
    xdp_mmap_offsets offsets;
    socklen_t optlen = sizeof( offsets );
    LINUX_CHECK( getsockopt( socketFileDesc, SOL_XDP, XDP_MMAP_OFFSETS, &offsets, &optlen ) );
    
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
    constexpr u64 FILL_INIT_FRAME_COUNT = UMEM_NUM_FRAMES / 2;
    for( u64 ei = 0; ei < FILL_INIT_FRAME_COUNT; ei++ )
    {
        fillRing.entries[ ei ] =  ei * UMEM_FRAME_SIZE;
    }
    *fillRing.producer = FILL_INIT_FRAME_COUNT;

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

    // assert interface exists
    HT_ASSERT( if_nametoindex( ifname ) );

    LoadAndAttachXdpProgram( ifname, socketFileDesc, queueId );

    sockaddr_xdp sxdp = {
        .sxdp_family    = AF_XDP,
        .sxdp_ifindex   = if_nametoindex( ifname ),
        .sxdp_queue_id  = queueId,
    };
    LINUX_CHECK( bind( socketFileDesc, ( sockaddr* ) &sxdp, sizeof( sxdp ) ) );

    return {
        .rxRing          = rxRing,
        .txRing          = txRing,
        .fillRing        = fillRing,
        .compRing        = compRing,
        .umemBuffer      = ( u8* ) umemBuffer,
        .socketFileDesc  = socketFileDesc,
        .rxNumPackets    = 0,
    };
}

struct umem_addr_stack
{
    u64*    addrs;
    u32     sp;
    u32     size;
};

void UmemAddrStackPush( umem_addr_stack* s, u64 addr )
{
    HT_ASSERT( s->sp < s->size );
    s->addrs[ s->sp ] = addr;
    s->sp++;
}

u64 UmemAddrStackPop( umem_addr_stack* s )
{
    HT_ASSERT( s->sp > 0 );
    s->sp--;
    return s->addrs[ s->sp ];
}

struct __attribute__(( packed )) eth_hdr
{
    u8  dstMac[ 6 ];
    u8  srcMac[ 6 ];
    u16 etherType;
};

struct __attribute__(( packed )) ip_hdr
{
    u8  versionIhl;
    u8  dscp;
    u16 totalLen;
    u16 id;
    u16 flagsFrag;
    u8  ttl;
    u8  protocol;
    u16 checksum;
    u32 srcIp;
    u32 dstIp;
};

struct __attribute__(( packed )) icmp_hdr
{
    u8  type;
    u8  code;
    u16 checksum;
    u16 id;
    u16 seq;
};

void PongReplyInplace( u8* rawFrame )
{
	eth_hdr* eth = ( eth_hdr* ) rawFrame;
	ip_hdr*  ip  = ( ip_hdr* )( rawFrame + sizeof( eth_hdr ) );

	u8 tmpMacAddr[ 6 ];
    memcpy( tmpMacAddr, eth->dstMac, 6 );
    memcpy( eth->dstMac, eth->srcMac, 6 );
    memcpy( eth->srcMac, tmpMacAddr, 6 );

	u32 tmpIp  = ip->srcIp;
	ip->srcIp  = ip->dstIp;
	ip->dstIp  = tmpIp;

	// IHL is lower nibble of versionIhl, in 4-byte units
	u32 ipHdrLen = ( ip->versionIhl & 0x0F ) * 4;

	constexpr u8 ICMP = 0x01;
	if( ICMP == ip->protocol )
	{
    	icmp_hdr* icmp = ( icmp_hdr* ) ( ( u8* ) ip + ipHdrLen );
		icmp->type = 0; // echo reply
	}
}

constexpr u32 BATCH_SIZE = 32;

int main( int argc, char *argv[] )
{
#ifdef DEBUG
    volatile bool waitForDebugger = true;
    while( waitForDebugger ) {}
#endif

    virtual_arena virtMem = { 1 * GB };
    if( argc < 2 ) 
    {
        fprintf( stderr, "Usage: %s <interface>\n", argv[ 0 ] );
        return 1;
    }

    const char* ifname = argv[ 1 ];
    xdp_umem_socket umemSkt = CreateAfXdpSocket( &virtMem, ifname, 0 );

    printf( "AF_XDP socket created on %s, entering receive loop\n", ifname );

    umem_addr_stack umemAddrStack = {
        .addrs  = ArenaNewArray<u64>( virtMem, UMEM_NUM_FRAMES ),
        .sp     = 0,
        .size   = UMEM_NUM_FRAMES
    };
    for( u64 fi = UMEM_NUM_FRAMES / 2; fi < UMEM_NUM_FRAMES; fi++ )
    {
        UmemAddrStackPush( &umemAddrStack, fi * UMEM_FRAME_SIZE );
    }

    i64 pendingTx = 0;
    for( ;; )
    {   
        if( pendingTx > 0 )
        {
            u64 frameAddrs[ BATCH_SIZE ]; 
            u32 compFramesCount = XdpRingDrainN( &umemSkt.compRing, frameAddrs, BATCH_SIZE );
            if( compFramesCount > 0 )
            {
                XdpRingProduceN( &umemSkt.fillRing, std::data( frameAddrs ), compFramesCount );
                pendingTx -= compFramesCount;
            }
        }
        
        xdp_desc descs[ BATCH_SIZE ]; 
        u32 receivedCount  = XdpRingDrainN( &umemSkt.rxRing, std::data( descs ), BATCH_SIZE );
        if( 0 == receivedCount  ) continue;

        for( u32 rxi = 0; rxi < receivedCount; rxi++ )
        {
            u64 frameAddr = descs[ rxi ].addr;
            u8* pkt = umemSkt.umemBuffer + frameAddr;
            PongReplyInplace( pkt );

            //process(pkt, rx_batch[i].len);
            //UmemAddrStackPush( &umemAddrStack, frameAddr );
        }
        XdpRingProduceN( &umemSkt.txRing, std::data( descs ), receivedCount  );
        pendingTx += receivedCount ;

        sendto( umemSkt.socketFileDesc, NULL, 0, MSG_DONTWAIT, NULL, 0 );
    }

    return 0;
}