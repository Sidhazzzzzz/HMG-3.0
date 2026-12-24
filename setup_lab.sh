#!/usr/bin/env bash
set -e

# Clean up previous runs
for ns in attacker normal protected; do
  sudo ip netns del $ns 2>/dev/null || true
done
for veth in veth-attacker veth-normal veth-protected; do
  sudo ip link del $veth 2>/dev/null || true
done
sudo ip link del br-lan 2>/dev/null || true
sudo ip link del br-prot 2>/dev/null || true
sudo nft delete table inet hmg_guard 2>/dev/null || true

# Create LAN bridge and Protected Zone bridge
sudo ip link add name br-lan type bridge
sudo ip addr add 10.10.10.1/24 dev br-lan
sudo ip link set br-lan up

sudo ip link add name br-prot type bridge
sudo ip addr add 10.10.20.1/24 dev br-prot
sudo ip link set br-prot up

# Enable Linux L3 routing between zones
sudo sysctl -w net.ipv4.ip_forward=1 >/dev/null

create_node() {
  local NAME=$1
  local BRIDGE=$2
  local IP=$3
  local GW=$4
  sudo ip netns add $NAME
  sudo ip link add veth-$NAME type veth peer name eth0-$NAME
  sudo ip link set veth-$NAME master $BRIDGE
  sudo ip link set veth-$NAME up
  sudo ip link set eth0-$NAME netns $NAME
  sudo ip netns exec $NAME ip link set lo up
  sudo ip netns exec $NAME ip link set eth0-$NAME up
  sudo ip netns exec $NAME ip addr add $IP/24 dev eth0-$NAME
  sudo ip netns exec $NAME ip route add default via $GW
}

create_node attacker  br-lan  10.10.10.10 10.10.10.1
create_node normal    br-lan  10.10.10.20 10.10.10.1
create_node protected br-prot 10.10.20.50 10.10.20.1

# Initialize nftables enforcement table with timeout-based atomic set
sudo nft add table inet hmg_guard
sudo nft add set inet hmg_guard quarantined_ips '{ type ipv4_addr; flags timeout; timeout 1h; }'
sudo nft add chain inet hmg_guard forward '{ type filter hook forward priority 0; policy accept; }'
sudo nft add rule inet hmg_guard forward ip saddr @quarantined_ips ip daddr 10.10.20.50 drop
sudo nft add chain inet hmg_guard input '{ type filter hook input priority 0; policy accept; }'
sudo nft add rule inet hmg_guard input ip saddr @quarantined_ips tcp dport '{ 8000, 5173 }' drop
sudo nft -f - <<'EOF'
add rule inet hmg_guard input iifname != { "lo", "br-lan" } tcp dport 8000 drop
EOF

echo "Lab ready: LAN GW=10.10.10.1 | Attacker=10.10.10.10 | Normal=10.10.10.20 | Protected=10.10.20.50"
