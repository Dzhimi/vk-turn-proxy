package srtpwrap

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
)

func TestClientServerRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	server, err := Listen(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer server.Close()

	clientUnderlay, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer clientUnderlay.Close()

	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := server.Accept(ctx)
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()

	client, err := Client(ctx, clientUnderlay, server.Addr(), nil)
	if err != nil {
		t.Fatalf("Client handshake: %v", err)
	}
	defer client.Close()

	var serverConn net.Conn
	select {
	case serverConn = <-accepted:
	case err := <-acceptErr:
		t.Fatalf("server Accept: %v", err)
	case <-ctx.Done():
		t.Fatalf("timed out waiting for server Accept: %v", ctx.Err())
	}
	defer serverConn.Close()

	payload := bytes.Repeat([]byte("JPN-SRTP-roundtrip-"), 24)
	echoDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		n, err := serverConn.Read(buf)
		if err != nil {
			echoDone <- err
			return
		}
		_, err = serverConn.Write(buf[:n])
		echoDone <- err
	}()

	if _, err := client.Write(payload); err != nil {
		t.Fatalf("client Write: %v", err)
	}
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 2048)
	n, err := client.Read(got)
	if err != nil {
		t.Fatalf("client Read: %v", err)
	}
	if !bytes.Equal(got[:n], payload) {
		t.Fatalf("round-trip mismatch: got %d bytes, want %d", n, len(payload))
	}
	if err := <-echoDone; err != nil {
		t.Fatalf("server echo: %v", err)
	}
}
