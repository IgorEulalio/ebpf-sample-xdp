# eBPF XDP Packet Tracker

Monitor network packets in real-time using eBPF XDP (eXpress Data Path).

Tracks TCP, UDP, and ICMP packets with process identification.

## Prerequisites

```bash
# Install eBPF toolchain
sudo apt update
sudo apt install -y \
    clang \
    llvm \
    libbpf-dev \
    linux-headers-$(uname -r) \
    golang-go \
    make
```

## Build

Preferably run this in a linux box like Lima, Vagrant, etc.

```bash
make
```

## Run

```bash
# Monitor all packets on loopback interface (default)
sudo ./xdp_tracker

# Monitor specific network interface
sudo ./xdp_tracker -iface eth0

# Filter by IP address
sudo ./xdp_tracker -ip 192.168.1.100

# Filter by port
sudo ./xdp_tracker -port 8080

# Filter by protocol
sudo ./xdp_tracker -protocol tcp

# Combine filters
sudo ./xdp_tracker -iface eth0 -port 443 -protocol tcp
```

## Testing

Open another terminal in the same VM:

```bash
# Generate some local traffic
curl http://localhost:8080
ping 127.0.0.1
nc -l 9999 &
echo "test" | nc localhost 9999
```

## Example Output

```
xdp_packet_tracker: 19:45:00 [#1] 127.0.0.1:41234 (curl/12345) -> 127.0.0.1:8080 (nginx/678) | Protocol: TCP [SYN] | Size: 60 bytes
xdp_packet_tracker: 19:45:00 [#2] 127.0.0.1:8080 (nginx/678) -> 127.0.0.1:41234 (curl/12345) | Protocol: TCP [SYN,ACK] | Size: 60 bytes
xdp_packet_tracker: 19:45:00 [#3] 127.0.0.1:41234 (curl/12345) -> 127.0.0.1:8080 (nginx/678) | Protocol: TCP [ACK] | Size: 52 bytes
```

## Clean

```bash
make clean
```
