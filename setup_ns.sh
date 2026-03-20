#!/bin/bash
N=${1:-2}

for i in $(seq 1 $N); do
    sudo ip netns del node$i 2>/dev/null || true
    sudo ip link del veth$i 2>/dev/null || true
done
sudo ip link del br0 2>/dev/null || true

sudo ip link add br0 type bridge
sudo ip link set br0 up

for i in $(seq 1 $N); do
    sudo ip netns add node$i
    sudo ip link add veth$i type veth peer name veth_br$i
    sudo ip link set veth_br$i master br0
    sudo ip link set veth_br$i up
    sudo ip link set veth$i netns node$i
    sudo ip netns exec node$i bash -c "
        ip link set lo up
        ip link set veth$i address 02:00:00:00:00:0$i
        ip addr add 10.0.0.$i/24 dev veth$i
        ip link set veth$i up
    "
    echo "node $i: netns=node$i iface=veth$i ip=10.0.0.$i mac=02:00:00:00:00:0$i"
done