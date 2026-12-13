package main

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cacggghp/vk-turn-proxy/tcputil"
	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
	"github.com/xtaci/smux"
)

const (
	heartbeatMagic            = "JPNHBT01"
	heartbeatLegacyPacketSize = 13
	heartbeatSessionIDSize    = 16
	heartbeatSequenceOffset   = len(heartbeatMagic) + 1 + heartbeatSessionIDSize
	heartbeatPacketSize       = heartbeatSequenceOffset + 4
	heartbeatPingType         = byte(1)
	heartbeatPongType         = byte(2)
	heartbeatCheckEvery       = 1 * time.Second
	heartbeatDeadAfter        = 30 * time.Second
	heartbeatWriteTimeout     = 10 * time.Second
)

// heartbeatGroup tracks every DTLS connection opened by one client process.
// All streams share one last-PING timestamp, so activity on any stream keeps
// the whole client session alive. Legacy 13-byte heartbeat packets remain
// supported, but cannot be grouped.
type heartbeatGroup struct {
	sessionID     [heartbeatSessionIDSize]byte
	streams       map[net.Conn]context.CancelFunc
	lastHeartbeat atomic.Int64
}

func (g *heartbeatGroup) recordPing() {
	g.lastHeartbeat.Store(time.Now().UnixNano())
}

func (g *heartbeatGroup) timedOut(now time.Time) bool {
	last := g.lastHeartbeat.Load()
	return last != 0 && now.Sub(time.Unix(0, last)) >= heartbeatDeadAfter
}

var heartbeatGroups = struct {
	sync.Mutex
	groups map[[heartbeatSessionIDSize]byte]*heartbeatGroup
}{
	groups: make(map[[heartbeatSessionIDSize]byte]*heartbeatGroup),
}

// detachHeartbeatGroupLocked removes a group and snapshots its cancellation
// callbacks. The caller must hold heartbeatGroups.Mutex.
func detachHeartbeatGroupLocked(group *heartbeatGroup) []context.CancelFunc {
	if heartbeatGroups.groups[group.sessionID] != group {
		return nil
	}
	delete(heartbeatGroups.groups, group.sessionID)
	cancels := make([]context.CancelFunc, 0, len(group.streams))
	for _, cancel := range group.streams {
		cancels = append(cancels, cancel)
	}
	return cancels
}

func cancelHeartbeatGroup(sessionID [heartbeatSessionIDSize]byte, cancels []context.CancelFunc) {
	log.Printf("[HEARTBEAT] SESSION TIMEOUT id=%x; closing %d registered streams", sessionID, len(cancels))
	for _, cancel := range cancels {
		cancel()
	}
}

func registerHeartbeatConnection(sessionID [heartbeatSessionIDSize]byte, conn net.Conn, cancel context.CancelFunc) (*heartbeatGroup, func()) {
	heartbeatGroups.Lock()
	group := heartbeatGroups.groups[sessionID]
	var expiredCancels []context.CancelFunc
	if group != nil && group.timedOut(time.Now()) {
		expiredCancels = detachHeartbeatGroupLocked(group)
		group = nil
	}
	if group == nil {
		group = &heartbeatGroup{
			sessionID: sessionID,
			streams:   make(map[net.Conn]context.CancelFunc),
		}
		heartbeatGroups.groups[sessionID] = group
	}
	group.streams[conn] = cancel
	group.recordPing()
	heartbeatGroups.Unlock()

	if len(expiredCancels) != 0 {
		cancelHeartbeatGroup(sessionID, expiredCancels)
	}

	return group, func() {
		heartbeatGroups.Lock()
		if current := heartbeatGroups.groups[sessionID]; current == group {
			delete(group.streams, conn)
			if len(group.streams) == 0 {
				delete(heartbeatGroups.groups, sessionID)
			}
		}
		heartbeatGroups.Unlock()
	}
}

// recordHeartbeatPing serializes session activity updates with timeout removal.
// A PING that wins this lock refreshes the session; a timeout that wins it
// closes the old group and prevents a late PING from reviving it.
func recordHeartbeatPing(group *heartbeatGroup) bool {
	heartbeatGroups.Lock()
	if heartbeatGroups.groups[group.sessionID] != group {
		heartbeatGroups.Unlock()
		return false
	}
	if group.timedOut(time.Now()) {
		cancels := detachHeartbeatGroupLocked(group)
		heartbeatGroups.Unlock()
		cancelHeartbeatGroup(group.sessionID, cancels)
		return false
	}
	group.recordPing()
	heartbeatGroups.Unlock()
	return true
}

func closeHeartbeatGroupIfTimedOut(group *heartbeatGroup) bool {
	heartbeatGroups.Lock()
	if heartbeatGroups.groups[group.sessionID] != group || !group.timedOut(time.Now()) {
		heartbeatGroups.Unlock()
		return false
	}
	cancels := detachHeartbeatGroupLocked(group)
	heartbeatGroups.Unlock()

	cancelHeartbeatGroup(group.sessionID, cancels)
	return true
}

// parseHeartbeatPing accepts both the legacy 13-byte format and the new
// 29-byte format containing a shared 16-byte client session ID.
func parseHeartbeatPing(packet []byte) (sessionID [heartbeatSessionIDSize]byte, sequence uint32, ok bool, hasSessionID bool) {
	if len(packet) < len(heartbeatMagic) || string(packet[:len(heartbeatMagic)]) != heartbeatMagic ||
		packet[len(heartbeatMagic)] != heartbeatPingType {
		return sessionID, 0, false, false
	}

	if len(packet) == heartbeatLegacyPacketSize {
		sequence = binary.BigEndian.Uint32(packet[len(heartbeatMagic)+1:])
		return sessionID, sequence, true, false
	}

	if len(packet) != heartbeatPacketSize {
		return sessionID, 0, false, false
	}

	copy(sessionID[:], packet[len(heartbeatMagic)+1:heartbeatSequenceOffset])
	sequence = binary.BigEndian.Uint32(packet[heartbeatSequenceOffset:])
	return sessionID, sequence, true, true
}

func makeHeartbeatPong(ping []byte) []byte {
	pong := make([]byte, len(ping))
	copy(pong, ping)
	pong[len(heartbeatMagic)] = heartbeatPongType
	return pong
}

func main() {
	listen := flag.String("listen", "0.0.0.0:56000", "listen on ip:port")
	connect := flag.String("connect", "", "connect to ip:port")
	vlessMode := flag.Bool("vless", false, "VLESS mode: forward TCP connections (for VLESS) instead of UDP packets")
	flag.Parse()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signalChan := make(chan os.Signal, 1)
	signal.Notify(signalChan, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-signalChan
		log.Printf("Terminating...\n")
		cancel()
		<-signalChan
		log.Fatalf("Exit...\n")
	}()

	addr, err := net.ResolveUDPAddr("udp", *listen)
	if err != nil {
		panic(err)
	}
	if len(*connect) == 0 {
		log.Panicf("server address is required")
	}
	// Generate a certificate and private key to secure the connection
	certificate, genErr := selfsign.GenerateSelfSigned()
	if genErr != nil {
		panic(genErr)
	}

	//
	// Everything below is the pion-DTLS API! Thanks for using it ❤️.
	//

	// Connect to a DTLS server
	listener, err := dtls.ListenWithOptions(
		"udp",
		addr,
		dtls.WithCertificates(certificate),
		dtls.WithExtendedMasterSecret(dtls.RequireExtendedMasterSecret),
		dtls.WithCipherSuites(dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256),
		dtls.WithConnectionIDGenerator(dtls.RandomCIDGenerator(8)),
	)
	if err != nil {
		panic(err)
	}
	context.AfterFunc(ctx, func() {
		if err = listener.Close(); err != nil {
			panic(err)
		}
	})

	fmt.Println("Listening")

	wg1 := sync.WaitGroup{}
	for {
		select {
		case <-ctx.Done():
			wg1.Wait()
			return
		default:
		}
		// Wait for a connection.
		conn, err := listener.Accept()
		if err != nil {
			log.Println(err)
			continue
		}
		wg1.Add(1)
		go func(conn net.Conn) {
			defer wg1.Done()
			defer func() {
				if closeErr := conn.Close(); closeErr != nil {
					log.Printf("failed to close incoming connection: %s", closeErr)
				}
			}()
			log.Printf("Connection from %s\n", conn.RemoteAddr())

			// Perform the handshake with a 30-second timeout
			ctx1, cancel1 := context.WithTimeout(ctx, 30*time.Second)
			defer cancel1()

			dtlsConn, ok := conn.(*dtls.Conn)
			if !ok {
				log.Println("Type error: expected *dtls.Conn")
				return
			}
			log.Println("Start handshake")
			if err := dtlsConn.HandshakeContext(ctx1); err != nil {
				log.Printf("Handshake failed: %v", err)
				return
			}
			log.Println("Handshake done")

			if *vlessMode {
				handleVLESSConnection(ctx, dtlsConn, *connect)
			} else {
				handleUDPConnection(ctx, conn, *connect)
			}

			log.Printf("Connection closed: %s\n", conn.RemoteAddr())
		}(conn)
	}
}

// handleUDPConnection forwards DTLS packets to a UDP backend (WireGuard).
func handleUDPConnection(ctx context.Context, conn net.Conn, connectAddr string) {
	serverConn, err := net.Dial("udp", connectAddr)
	if err != nil {
		log.Println(err)
		return
	}
	defer func() {
		if closeErr := serverConn.Close(); closeErr != nil {
			log.Printf("failed to close outgoing connection: %s", closeErr)
		}
	}()

	ctx2, cancel2 := context.WithCancel(ctx)
	defer cancel2()

	context.AfterFunc(ctx2, func() {
		if err := conn.SetDeadline(time.Now()); err != nil {
			log.Printf("failed to set incoming deadline: %s", err)
		}
		if err := serverConn.SetDeadline(time.Now()); err != nil {
			log.Printf("failed to set outgoing deadline: %s", err)
		}
	})

	// New clients share one heartbeat clock across all DTLS streams.
	// Legacy clients retain a per-connection heartbeat clock.
	var lastLegacyHeartbeat atomic.Int64
	var heartbeatGroupRef atomic.Pointer[heartbeatGroup]
	var unregisterHeartbeat func()
	defer func() {
		if unregisterHeartbeat != nil {
			unregisterHeartbeat()
		}
	}()
	var dtlsWriteMu sync.Mutex

	var wg sync.WaitGroup
	wg.Add(3)

	// DTLS -> WireGuard. Heartbeat control frames are consumed locally.
	go func() {
		defer wg.Done()
		defer cancel2()
		buf := make([]byte, 1600)
		for {
			select {
			case <-ctx2.Done():
				return
			default:
			}

			if err := conn.SetReadDeadline(time.Now().Add(30 * time.Minute)); err != nil {
				log.Printf("failed to set DTLS read deadline: %v", err)
				return
			}
			n, readErr := conn.Read(buf)
			if readErr != nil {
				log.Printf("DTLS read failed: %v", readErr)
				return
			}

			packet := buf[:n]
			if sessionID, sequence, isPing, hasSessionID := parseHeartbeatPing(packet); isPing {
				if hasSessionID {
					if lastLegacyHeartbeat.Load() != 0 {
						log.Printf("[HEARTBEAT] protocol changed mid-connection from %s; closing", conn.RemoteAddr())
						cancel2()
						return
					}
					group := heartbeatGroupRef.Load()
					if group == nil {
						var unregister func()
						group, unregister = registerHeartbeatConnection(sessionID, conn, cancel2)
						heartbeatGroupRef.Store(group)
						unregisterHeartbeat = unregister
						log.Printf("[HEARTBEAT] STREAM REGISTERED id=%x from %s", sessionID, conn.RemoteAddr())
					} else if sessionID != group.sessionID {
						log.Printf("[HEARTBEAT] SESSION ID CHANGED from %s; closing connection", conn.RemoteAddr())
						cancel2()
						return
					}
					// Any stream's PING refreshes the shared client-session clock.
					if !recordHeartbeatPing(group) {
						log.Printf("[HEARTBEAT] PING for expired session id=%x from %s; closing stream", sessionID, conn.RemoteAddr())
						cancel2()
						return
					}
				} else if heartbeatGroupRef.Load() != nil {
					log.Printf("[HEARTBEAT] legacy heartbeat received after session registration from %s; closing", conn.RemoteAddr())
					cancel2()
					return
				} else {
					lastLegacyHeartbeat.Store(time.Now().UnixNano())
				}

				log.Printf("[HEARTBEAT] PING RECEIVED from %s (sequence %d)", conn.RemoteAddr(), sequence)
				pong := makeHeartbeatPong(packet)

				dtlsWriteMu.Lock()
				log.Printf("[HEARTBEAT] PONG SENDING to %s (sequence %d)", conn.RemoteAddr(), sequence)
				if deadlineErr := conn.SetWriteDeadline(time.Now().Add(heartbeatWriteTimeout)); deadlineErr != nil {
					log.Printf("[HEARTBEAT] PONG WRITE DEADLINE FAILED to %s (sequence %d): %v", conn.RemoteAddr(), sequence, deadlineErr)
				}
				written, writeErr := conn.Write(pong)
				dtlsWriteMu.Unlock()

				if writeErr != nil {
					log.Printf("[HEARTBEAT] PONG FAILED to %s (sequence %d): %v", conn.RemoteAddr(), sequence, writeErr)
					return
				}
				if written != len(pong) {
					log.Printf("[HEARTBEAT] PONG FAILED to %s (sequence %d): short write (%d/%d bytes)", conn.RemoteAddr(), sequence, written, len(pong))
					return
				}

				log.Printf("[HEARTBEAT] PONG SENT to %s (sequence %d, %d bytes)", conn.RemoteAddr(), sequence, written)
				continue
			}

			if err := serverConn.SetWriteDeadline(time.Now().Add(30 * time.Minute)); err != nil {
				log.Printf("failed to set WireGuard write deadline: %v", err)
				return
			}
			if _, err := serverConn.Write(packet); err != nil {
				log.Printf("WireGuard write failed: %v", err)
				return
			}
		}
	}()

	// WireGuard -> DTLS.
	go func() {
		defer wg.Done()
		defer cancel2()
		buf := make([]byte, 1600)
		for {
			select {
			case <-ctx2.Done():
				return
			default:
			}

			if err := serverConn.SetReadDeadline(time.Now().Add(30 * time.Minute)); err != nil {
				log.Printf("failed to set WireGuard read deadline: %v", err)
				return
			}
			n, readErr := serverConn.Read(buf)
			if readErr != nil {
				log.Printf("WireGuard read failed: %v", readErr)
				return
			}

			dtlsWriteMu.Lock()
			_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Minute))
			_, writeErr := conn.Write(buf[:n])
			dtlsWriteMu.Unlock()
			if writeErr != nil {
				log.Printf("DTLS write failed: %v", writeErr)
				return
			}
		}
	}()

	// A client that never sends PING is treated as a legacy client.
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(heartbeatCheckEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ctx2.Done():
				return
			case <-ticker.C:
				if group := heartbeatGroupRef.Load(); group != nil {
					if closeHeartbeatGroupIfTimedOut(group) {
						log.Printf("[HEARTBEAT] timeout from %s for session id=%x", conn.RemoteAddr(), group.sessionID)
						return
					}
					continue
				}

				last := lastLegacyHeartbeat.Load()
				if last != 0 && time.Since(time.Unix(0, last)) >= heartbeatDeadAfter {
					log.Printf("[HEARTBEAT] legacy heartbeat timeout from %s; closing connection only", conn.RemoteAddr())
					cancel2()
					return
				}
			}
		}
	}()

	wg.Wait()
}

// handleVLESSConnection creates a KCP+smux session over DTLS and forwards
// each smux stream as a TCP connection to the backend (Xray/VLESS).
func handleVLESSConnection(ctx context.Context, dtlsConn net.Conn, connectAddr string) {
	// 1. Create KCP session over DTLS
	kcpSess, err := tcputil.NewKCPOverDTLS(dtlsConn, true)
	if err != nil {
		log.Printf("KCP session error: %s", err)
		return
	}
	defer func() {
		if err := kcpSess.Close(); err != nil {
			log.Printf("failed to close KCP session: %v", err)
		}
	}()
	log.Printf("KCP session established (server)")

	// 2. Create smux server session over KCP
	smuxSess, err := smux.Server(kcpSess, tcputil.DefaultSmuxConfig())
	if err != nil {
		log.Printf("smux server error: %s", err)
		return
	}
	defer func() {
		if err := smuxSess.Close(); err != nil {
			log.Printf("failed to close smux session: %v", err)
		}
	}()
	log.Printf("smux session established (server)")

	// 3. Accept smux streams and forward to backend via TCP
	var wg sync.WaitGroup
	for {
		stream, err := smuxSess.AcceptStream()
		if err != nil {
			select {
			case <-ctx.Done():
			default:
				log.Printf("smux accept error: %s", err)
			}
			break
		}

		wg.Add(1)
		go func(s *smux.Stream) {
			defer wg.Done()

			defer func() {
				if err := s.Close(); err != nil && err != smux.ErrGoAway {
					log.Printf("failed to close smux stream: %v", err)
				}
			}()

			// Connect to backend (Xray/VLESS)
			backendConn, err := net.DialTimeout("tcp", connectAddr, 10*time.Second)
			if err != nil {
				log.Printf("backend dial error: %s", err)
				return
			}
			defer func() {
				if err := backendConn.Close(); err != nil {
					log.Printf("failed to close backend connection: %v", err)
				}
			}()

			// Bidirectional copy
			pipeConn(ctx, s, backendConn)
		}(stream)
	}
	wg.Wait()
}

// pipeConn copies data bidirectionally between two connections.
func pipeConn(ctx context.Context, c1, c2 net.Conn) {
	ctx2, cancel := context.WithCancel(ctx)
	defer cancel()

	context.AfterFunc(ctx2, func() {
		if err := c1.SetDeadline(time.Now()); err != nil {
			log.Printf("pipeConn: failed to set deadline c1: %v", err)
		}
		if err := c2.SetDeadline(time.Now()); err != nil {
			log.Printf("pipeConn: failed to set deadline c2: %v", err)
		}
	})

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		if _, err := io.Copy(c1, c2); err != nil {
			log.Printf("pipeConn: c1<-c2 copy error: %v", err)
		}
	}()

	go func() {
		defer wg.Done()
		if _, err := io.Copy(c2, c1); err != nil {
			log.Printf("pipeConn: c2<-c1 copy error: %v", err)
		}
	}()

	wg.Wait()

	// Reset deadlines
	_ = c1.SetDeadline(time.Time{})
	_ = c2.SetDeadline(time.Time{})
}
