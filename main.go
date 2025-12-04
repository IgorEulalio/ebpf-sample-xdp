package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -type packet_event ebpf xdp_packet_tracker.c

const version = "v0.1.0"

type config struct {
	ifaceName      string
	filterIP       string
	filterPort     int
	filterProtocol string
}

type ProcessInfo struct {
	PID  int
	Name string
}

type ProcessCache struct {
	mu          sync.RWMutex
	portToProc  map[int]*ProcessInfo
	lastRefresh time.Time
}

func newProcessCache() *ProcessCache {
	return &ProcessCache{
		portToProc: make(map[int]*ProcessInfo),
	}
}

func (pc *ProcessCache) refresh() error {
	pc.mu.Lock()
	defer pc.mu.Unlock()

	// Clear old cache
	pc.portToProc = make(map[int]*ProcessInfo)

	// Parse /proc/net/tcp and /proc/net/tcp6
	for _, filename := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(filename)
		if err != nil {
			continue // Skip if file doesn't exist
		}

		lines := strings.Split(string(data), "\n")
		for i, line := range lines {
			if i == 0 || line == "" {
				continue // Skip header
			}

			fields := strings.Fields(line)
			if len(fields) < 10 {
				continue
			}

			// Parse local address (format: "0100007F:1F90" = 127.0.0.1:8080)
			localAddr := fields[1]
			parts := strings.Split(localAddr, ":")
			if len(parts) != 2 {
				continue
			}

			// Convert hex port to decimal
			portHex := parts[1]
			port, err := strconv.ParseInt(portHex, 16, 64)
			if err != nil {
				continue
			}

			// Get inode
			inode := fields[9]

			// Find process that owns this inode
			pid, err := findPIDByInode(inode)
			if err != nil {
				continue
			}

			// Get process name
			name := getProcessName(pid)

			pc.portToProc[int(port)] = &ProcessInfo{
				PID:  pid,
				Name: name,
			}
		}
	}

	pc.lastRefresh = time.Now()
	return nil
}

func findPIDByInode(inode string) (int, error) {
	// Search /proc/*/fd/* for socket:[inode]
	procs, err := filepath.Glob("/proc/[0-9]*/fd/*")
	if err != nil {
		return 0, err
	}

	target := fmt.Sprintf("socket:[%s]", inode)
	for _, fdPath := range procs {
		link, err := os.Readlink(fdPath)
		if err != nil {
			continue
		}

		if link == target {
			// Extract PID from path like /proc/1234/fd/3
			parts := strings.Split(fdPath, "/")
			if len(parts) >= 3 {
				pid, err := strconv.Atoi(parts[2])
				if err == nil {
					return pid, nil
				}
			}
		}
	}

	return 0, fmt.Errorf("PID not found for inode %s", inode)
}

func getProcessName(pid int) string {
	// Read /proc/<pid>/comm for short name
	commPath := fmt.Sprintf("/proc/%d/comm", pid)
	data, err := os.ReadFile(commPath)
	if err != nil {
		// Try cmdline as fallback
		cmdlinePath := fmt.Sprintf("/proc/%d/cmdline", pid)
		data, err = os.ReadFile(cmdlinePath)
		if err != nil {
			return "?"
		}
		// cmdline uses null bytes as separators, get first arg
		parts := bytes.Split(data, []byte{0})
		if len(parts) > 0 && len(parts[0]) > 0 {
			return filepath.Base(string(parts[0]))
		}
		return "?"
	}

	return strings.TrimSpace(string(data))
}

func (pc *ProcessCache) lookup(port int) *ProcessInfo {
	pc.mu.RLock()
	defer pc.mu.RUnlock()
	return pc.portToProc[port]
}

func parseFlags() *config {
	cfg := &config{}

	flag.StringVar(&cfg.ifaceName, "iface", "lo", "Network interface to attach XDP program to")
	flag.StringVar(&cfg.filterIP, "ip", "", "Filter by IP address (shows packets to/from this IP)")
	flag.IntVar(&cfg.filterPort, "port", 0, "Filter by port number (shows packets to/from this port)")
	flag.StringVar(&cfg.filterProtocol, "protocol", "", "Filter by protocol (tcp, udp, icmp)")
	flag.Parse()

	return cfg
}

func ipToString(ip uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d",
		byte(ip),
		byte(ip>>8),
		byte(ip>>16),
		byte(ip>>24))
}

func protocolToString(proto uint16) string {
	switch proto {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	default:
		return fmt.Sprintf("Unknown(%d)", proto)
	}
}

func tcpFlagsToString(flags uint8) string {
	if flags == 0 {
		return ""
	}

	var flagStrs []string
	if flags&0x01 != 0 {
		flagStrs = append(flagStrs, "FIN")
	}
	if flags&0x02 != 0 {
		flagStrs = append(flagStrs, "SYN")
	}
	if flags&0x04 != 0 {
		flagStrs = append(flagStrs, "RST")
	}
	if flags&0x08 != 0 {
		flagStrs = append(flagStrs, "PSH")
	}
	if flags&0x10 != 0 {
		flagStrs = append(flagStrs, "ACK")
	}
	if flags&0x20 != 0 {
		flagStrs = append(flagStrs, "URG")
	}

	result := ""
	for i, flag := range flagStrs {
		if i > 0 {
			result += ","
		}
		result += flag
	}
	return result
}

func matchesFilter(event *ebpfPacketEvent, cfg *config) bool {
	// Check IP filter
	if cfg.filterIP != "" {
		srcIP := ipToString(event.SrcIp)
		dstIP := ipToString(event.DstIp)
		if srcIP != cfg.filterIP && dstIP != cfg.filterIP {
			return false
		}
	}

	// Check port filter
	if cfg.filterPort != 0 {
		if int(event.SrcPort) != cfg.filterPort && int(event.DstPort) != cfg.filterPort {
			return false
		}
	}

	// Check protocol filter (case-insensitive)
	if cfg.filterProtocol != "" {
		proto := protocolToString(event.Protocol)
		if !strings.EqualFold(proto, cfg.filterProtocol) {
			return false
		}
	}

	return true
}

func main() {
	cfg := parseFlags()

	log.Printf("xdp_packet_tracker %s starting..", version)
	log.Printf("Attaching to interface: %s", cfg.ifaceName)

	// Log active filters
	if cfg.filterIP != "" {
		log.Printf("Filter: IP = %s", cfg.filterIP)
	}
	if cfg.filterPort != 0 {
		log.Printf("Filter: Port = %d", cfg.filterPort)
	}
	if cfg.filterProtocol != "" {
		log.Printf("Filter: Protocol = %s", strings.ToUpper(cfg.filterProtocol))
	}

	log.SetPrefix("xdp_packet_tracker: ")
	log.SetFlags(log.Ltime)

	// Initialize process cache
	procCache := newProcessCache()
	log.Println("Building process cache...")
	if err := procCache.refresh(); err != nil {
		log.Printf("Warning: failed to build process cache: %v", err)
	}

	// Refresh process cache every 5 seconds in background
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			procCache.refresh()
		}
	}()

	// Subscribe to signals for terminating the program.
	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)

	// Allow the current process to lock memory for eBPF resources.
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal(err)
	}

	// Load pre-compiled programs and maps into the kernel.
	objs := ebpfObjects{}
	if err := loadEbpfObjects(&objs, nil); err != nil {
		log.Fatalf("loading objects: %v", err)
	}
	defer objs.Close()

	// Get the network interface
	iface, err := net.InterfaceByName(cfg.ifaceName)
	if err != nil {
		log.Fatalf("getting interface %s: %v", cfg.ifaceName, err)
	}

	// Attach XDP program to the network interface
	xdpLink, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.XdpPacketTracker,
		Interface: iface.Index,
	})
	if err != nil {
		log.Fatalf("attaching XDP program: %v", err)
	}
	defer xdpLink.Close()

	log.Printf("XDP program attached to %s (index %d)", cfg.ifaceName, iface.Index)

	// Open a ringbuf reader from userspace RINGBUF map described in the
	// eBPF C program.
	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		log.Fatalf("opening ringbuf reader: %s", err)
	}
	defer rd.Close()

	// Close the reader when the process receives a signal, which will exit
	// the read loop.
	go func() {
		<-stopper

		if err := rd.Close(); err != nil {
			log.Fatalf("closing ringbuf reader: %s", err)
		}
	}()

	log.Println("Waiting for packets..")

	// bpfPacketEvent is generated by bpf2go.
	var event ebpfPacketEvent
	packetCount := 0
	for {
		record, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				log.Println("Received signal, exiting..")
				return
			}
			log.Printf("reading from reader: %s", err)
			continue
		}

		// Parse the ringbuf event entry into a packet_event structure.
		if err := binary.Read(bytes.NewBuffer(record.RawSample), binary.LittleEndian, &event); err != nil {
			log.Printf("parsing ringbuf event: %s", err)
			continue
		}

		// Apply filters
		if !matchesFilter(&event, cfg) {
			continue
		}

		packetCount++

		// Build output message with port and flag information
		var msg string
		if event.Protocol == 6 { // TCP
			flags := tcpFlagsToString(event.TcpFlags)

			// Lookup process info for source and destination ports
			srcProc := procCache.lookup(int(event.SrcPort))
			dstProc := procCache.lookup(int(event.DstPort))

			srcAddr := fmt.Sprintf("%s:%d", ipToString(event.SrcIp), event.SrcPort)
			dstAddr := fmt.Sprintf("%s:%d", ipToString(event.DstIp), event.DstPort)

			if srcProc != nil {
				srcAddr += fmt.Sprintf(" (%s/%d)", srcProc.Name, srcProc.PID)
			}
			if dstProc != nil {
				dstAddr += fmt.Sprintf(" (%s/%d)", dstProc.Name, dstProc.PID)
			}

			msg = fmt.Sprintf("[#%d] %s -> %s | Protocol: %s [%s] | Size: %d bytes",
				packetCount,
				srcAddr,
				dstAddr,
				protocolToString(event.Protocol),
				flags,
				event.PacketSize)
		} else if event.Protocol == 17 { // UDP
			// Lookup process info for source and destination ports
			srcProc := procCache.lookup(int(event.SrcPort))
			dstProc := procCache.lookup(int(event.DstPort))

			srcAddr := fmt.Sprintf("%s:%d", ipToString(event.SrcIp), event.SrcPort)
			dstAddr := fmt.Sprintf("%s:%d", ipToString(event.DstIp), event.DstPort)

			if srcProc != nil {
				srcAddr += fmt.Sprintf(" (%s/%d)", srcProc.Name, srcProc.PID)
			}
			if dstProc != nil {
				dstAddr += fmt.Sprintf(" (%s/%d)", dstProc.Name, dstProc.PID)
			}

			msg = fmt.Sprintf("[#%d] %s -> %s | Protocol: %s | Size: %d bytes",
				packetCount,
				srcAddr,
				dstAddr,
				protocolToString(event.Protocol),
				event.PacketSize)
		} else {
			msg = fmt.Sprintf("[#%d] %s -> %s | Protocol: %s | Size: %d bytes",
				packetCount,
				ipToString(event.SrcIp),
				ipToString(event.DstIp),
				protocolToString(event.Protocol),
				event.PacketSize)
		}
		log.Print(msg)
	}
}
