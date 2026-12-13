package main

import (
	"context"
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
	"github.com/cacggghp/vk-turn-proxy/server/srtpwrap"
	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
	"github.com/xtaci/smux"
)

const (
	heartbeatMagic        = "JPNHBT01"
	heartbeatPacketSize   = 13
	heartbeatPingType     = byte(1)
	heartbeatPongType     = byte(2)
	heartbeatCheckEvery   = 5 * time.Second
	heartbeatDeadAfter    = 60 * time.Second
	heartbeatWriteTimeout = 10 * time.Second
)

func isHeartbeatPing(packet []byte) bool {
	return len(packet) == heartbeatPacketSize &&
		string(packet[:len(heartbeatMagic)]) == heartbeatMagic &&
		packet[len(heartbeatMagic)] == heartbeatPingType
}

func makeHeartbeatPong(ping []byte) []byte {
	pong := make([]byte, heartbeatPacketSize)
	copy(pong, ping)
	pong[len(heartbeatMagic)] = heartbeatPongType
	return pong
}

func main() {
	listen := flag.String("listen", "0.0.0.0:56000", "listen on ip:port")
	connect := flag.String("connect", "", "connect to ip:port")
	vlessMode := flag.Bool("vless", false, "VLESS mode: forward TCP connections (for VLESS) instead of UDP packets")
	srtpMode := flag.Bool("srtp", false, "DTLS-SRTP transport for WireGuard UDP forwarding")
	flag.Parse()
	if *srtpMode && *vlessMode {
		log.Fatal("-srtp and -vless cannot be used together")
	}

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
	var legacyListener net.Listener
	var srtpListener *srtpwrap.Server

	if *srtpMode {
		srtpListener, err = srtpwrap.Listen(addr)
		if err != nil {
			panic(err)
		}
		context.AfterFunc(ctx, func() {
			if closeErr := srtpListener.Close(); closeErr != nil {
				log.Printf("failed to close SRTP listener: %v", closeErr)
			}
		})
		log.Printf("Listening for DTLS-SRTP on %s", srtpListener.Addr())
	} else {
		// Generate a certificate and private key to secure the Legacy DTLS connection.
		certificate, genErr := selfsign.GenerateSelfSigned()
		if genErr != nil {
			panic(genErr)
		}

		legacyListener, err = dtls.ListenWithOptions(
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
			if closeErr := legacyListener.Close(); closeErr != nil {
				log.Printf("failed to close Legacy DTLS listener: %v", closeErr)
			}
		})
		fmt.Printf("Listening for Legacy DTLS on %s\\n", addr)
	}

	wg1 := sync.WaitGroup{}
	for {
		select {
		case <-ctx.Done():
			wg1.Wait()
			return
		default:
		}
		// Wait for a connection.
		var conn net.Conn
		var err error
		if *srtpMode {
			conn, err = srtpListener.Accept(ctx)
		} else {
			conn, err = legacyListener.Accept()
		}
		if err != nil {
			if ctx.Err() != nil {
				continue
			}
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

			if *srtpMode {
				log.Printf("DTLS-SRTP handshake complete: %s", conn.RemoteAddr())
				handleSRTPConnection(ctx, conn, *connect)
				return
			}

			// Perform the Legacy DTLS handshake with a 30-second timeout.
			ctx1, cancel1 := context.WithTimeout(ctx, 30*time.Second)
			defer cancel1()

			dtlsConn, ok := conn.(*dtls.Conn)
			if !ok {
				log.Println("Type error: expected *dtls.Conn")
				return
			}
			log.Println("Start Legacy DTLS handshake")
			if err := dtlsConn.HandshakeContext(ctx1); err != nil {
				log.Printf("Legacy DTLS handshake failed: %v", err)
				return
			}
			log.Println("Legacy DTLS handshake done")

			if *vlessMode {
				handleVLESSConnection(ctx, dtlsConn, *connect)
			} else {
				handleUDPConnection(ctx, conn, *connect)
			}

			log.Printf("Connection closed: %s\n", conn.RemoteAddr())
		}(conn)
	}
}

// handleSRTPConnection forwards decrypted SRTP payloads to a UDP backend (WireGuard).
// The SRTP wrapper handles RTP framing, encryption and decryption. Heartbeat
// frames are intentionally not used on this transport.
func handleSRTPConnection(ctx context.Context, conn net.Conn, connectAddr string) {
	serverConn, err := net.Dial("udp", connectAddr)
	if err != nil {
		log.Printf("SRTP backend dial failed: %v", err)
		return
	}
	defer func() {
		if closeErr := serverConn.Close(); closeErr != nil {
			log.Printf("failed to close SRTP backend connection: %v", closeErr)
		}
	}()

	ctx2, cancel2 := context.WithCancel(ctx)
	defer cancel2()

	context.AfterFunc(ctx2, func() {
		if err := conn.SetDeadline(time.Now()); err != nil {
			log.Printf("failed to set SRTP connection deadline: %v", err)
		}
		if err := serverConn.SetDeadline(time.Now()); err != nil {
			log.Printf("failed to set SRTP backend deadline: %v", err)
		}
	})

	var wg sync.WaitGroup
	wg.Add(2)

	// Decrypted SRTP payload -> WireGuard.
	go func() {
		defer wg.Done()
		defer cancel2()
		buf := make([]byte, 1600)
		for {
			if err := conn.SetReadDeadline(time.Now().Add(30 * time.Minute)); err != nil {
				log.Printf("SRTP read deadline failed: %v", err)
				return
			}
			n, readErr := conn.Read(buf)
			if readErr != nil {
				if ctx2.Err() == nil {
					log.Printf("SRTP read failed: %v", readErr)
				}
				return
			}
			if err := serverConn.SetWriteDeadline(time.Now().Add(30 * time.Minute)); err != nil {
				log.Printf("WireGuard write deadline failed: %v", err)
				return
			}
			if _, err := serverConn.Write(buf[:n]); err != nil {
				log.Printf("WireGuard write from SRTP failed: %v", err)
				return
			}
		}
	}()

	// WireGuard -> encrypted SRTP payload.
	go func() {
		defer wg.Done()
		defer cancel2()
		buf := make([]byte, 1600)
		for {
			if err := serverConn.SetReadDeadline(time.Now().Add(30 * time.Minute)); err != nil {
				log.Printf("WireGuard read deadline failed: %v", err)
				return
			}
			n, readErr := serverConn.Read(buf)
			if readErr != nil {
				if ctx2.Err() == nil {
					log.Printf("WireGuard read for SRTP failed: %v", readErr)
				}
				return
			}
			if err := conn.SetWriteDeadline(time.Now().Add(30 * time.Minute)); err != nil {
				log.Printf("SRTP write deadline failed: %v", err)
				return
			}
			if _, err := conn.Write(buf[:n]); err != nil {
				log.Printf("SRTP write failed: %v", err)
				return
			}
		}
	}()

	wg.Wait()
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

	// Do not enforce the heartbeat timeout until this peer sends its first
	// valid PING. Older clients therefore keep the original forwarding behavior.
	var lastHeartbeat atomic.Int64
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
			if isHeartbeatPing(packet) {
				lastHeartbeat.Store(time.Now().UnixNano())
				pong := makeHeartbeatPong(packet)

				dtlsWriteMu.Lock()
				_ = conn.SetWriteDeadline(time.Now().Add(heartbeatWriteTimeout))
				_, writeErr := conn.Write(pong)
				dtlsWriteMu.Unlock()
				if writeErr != nil {
					log.Printf("heartbeat PONG write failed: %v", writeErr)
					return
				}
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
				last := lastHeartbeat.Load()
				if last == 0 {
					continue
				}
				if time.Since(time.Unix(0, last)) > heartbeatDeadAfter {
					log.Printf("heartbeat timeout from %s; closing session", conn.RemoteAddr())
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
