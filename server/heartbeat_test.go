package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestHeartbeatPingAndPong(t *testing.T) {
	var sessionID [heartbeatSessionIDSize]byte
	copy(sessionID[:], []byte("0123456789abcdef"))
	const sequence uint32 = 0x01020304

	ping := make([]byte, heartbeatPacketSize)
	copy(ping, heartbeatMagic)
	ping[len(heartbeatMagic)] = heartbeatPingType
	copy(ping[len(heartbeatMagic)+1:heartbeatSequenceOffset], sessionID[:])
	binary.BigEndian.PutUint32(ping[heartbeatSequenceOffset:], sequence)

	gotSessionID, gotSequence, ok, hasSessionID := parseHeartbeatPing(ping)
	if !ok || !hasSessionID {
		t.Fatal("valid session PING was not recognized")
	}
	if gotSessionID != sessionID {
		t.Fatal("parsed session ID does not match")
	}
	if gotSequence != sequence {
		t.Fatalf("PING sequence = %08x, want %08x", gotSequence, sequence)
	}

	pong := makeHeartbeatPong(ping)
	if len(pong) != heartbeatPacketSize {
		t.Fatalf("PONG length = %d, want %d", len(pong), heartbeatPacketSize)
	}
	if string(pong[:len(heartbeatMagic)]) != heartbeatMagic {
		t.Fatal("PONG magic does not match")
	}
	if pong[len(heartbeatMagic)] != heartbeatPongType {
		t.Fatalf("PONG type = %d, want %d", pong[len(heartbeatMagic)], heartbeatPongType)
	}
	if !bytes.Equal(pong[len(heartbeatMagic)+1:], ping[len(heartbeatMagic)+1:]) {
		t.Fatal("PONG did not echo the session ID and sequence")
	}
}

func TestHeartbeatAcceptsLegacyPing(t *testing.T) {
	ping := make([]byte, heartbeatLegacyPacketSize)
	copy(ping, heartbeatMagic)
	ping[len(heartbeatMagic)] = heartbeatPingType
	const sequence uint32 = 0x01020304
	binary.BigEndian.PutUint32(ping[len(heartbeatMagic)+1:], sequence)

	_, gotSequence, ok, hasSessionID := parseHeartbeatPing(ping)
	if !ok {
		t.Fatal("legacy PING was not recognized")
	}
	if hasSessionID {
		t.Fatal("legacy PING unexpectedly has a session ID")
	}
	if gotSequence != sequence {
		t.Fatalf("legacy PING sequence = %08x, want %08x", gotSequence, sequence)
	}
}

func TestHeartbeatRejectsMalformedPing(t *testing.T) {
	valid := make([]byte, heartbeatPacketSize)
	copy(valid, heartbeatMagic)
	valid[len(heartbeatMagic)] = heartbeatPingType

	if _, _, ok, _ := parseHeartbeatPing(valid[:len(valid)-1]); ok {
		t.Fatal("short packet was recognized as PING")
	}

	valid[0] ^= 0xff
	if _, _, ok, _ := parseHeartbeatPing(valid); ok {
		t.Fatal("packet with invalid magic was recognized as PING")
	}
}

func TestHeartbeatGroupUsesSharedActivityAcrossStreams(t *testing.T) {
	var sessionID [heartbeatSessionIDSize]byte
	sessionID[0] = 0x42

	conn1, peer1 := net.Pipe()
	defer conn1.Close()
	defer peer1.Close()
	conn2, peer2 := net.Pipe()
	defer conn2.Close()
	defer peer2.Close()

	group1, unregister1 := registerHeartbeatConnection(sessionID, conn1, func() {})
	defer unregister1()
	group2, unregister2 := registerHeartbeatConnection(sessionID, conn2, func() {})
	defer unregister2()

	if group1 != group2 {
		t.Fatal("streams with the same session ID did not share one heartbeat group")
	}

	now := time.Now()
	group1.lastHeartbeat.Store(now.Add(-heartbeatDeadAfter + time.Second).UnixNano())
	if group1.timedOut(now) {
		t.Fatal("session timed out before the 30-second inactivity threshold")
	}

	// A PING arriving on the second stream must refresh the shared session clock.
	group2.recordPing()
	if group2.timedOut(now.Add(time.Second)) {
		t.Fatal("activity on another stream did not refresh the shared session clock")
	}

	group2.lastHeartbeat.Store(now.Add(-heartbeatDeadAfter).UnixNano())
	if !group2.timedOut(now) {
		t.Fatal("session did not time out at the 30-second inactivity threshold")
	}
}

func TestHeartbeatTimeoutUnblocksAllRegisteredStreams(t *testing.T) {
	var sessionID [heartbeatSessionIDSize]byte
	sessionID[0] = 0x43

	type testStream struct {
		conn net.Conn
		peer net.Conn
		done chan error
	}
	streams := make([]testStream, 0, 2)
	var group *heartbeatGroup
	for i := 0; i < 2; i++ {
		conn, peer := net.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		context.AfterFunc(ctx, func() {
			_ = conn.SetDeadline(time.Now())
		})
		registeredGroup, unregister := registerHeartbeatConnection(sessionID, conn, cancel)
		if group == nil {
			group = registeredGroup
		} else if group != registeredGroup {
			t.Fatal("streams with the same session ID were placed in different groups")
		}
		defer unregister()
		s := testStream{conn: conn, peer: peer, done: make(chan error, 1)}
		streams = append(streams, s)
		go func(peer net.Conn, done chan<- error) {
			buf := make([]byte, 1)
			_, err := peer.Read(buf)
			done <- err
		}(peer, s.done)
	}
	defer func() {
		for _, s := range streams {
			_ = s.conn.Close()
			_ = s.peer.Close()
		}
	}()

	group.lastHeartbeat.Store(time.Now().Add(-heartbeatDeadAfter).UnixNano())
	if !closeHeartbeatGroupIfTimedOut(group) {
		t.Fatal("expired heartbeat group was not closed")
	}

	for i, s := range streams {
		select {
		case err := <-s.done:
			if err == nil {
				t.Fatalf("stream %d read unexpectedly succeeded after group shutdown", i+1)
			}
		case <-time.After(time.Second):
			t.Fatalf("stream %d remained blocked after group shutdown", i+1)
		}
	}
}

func TestHeartbeatGroupCancellationCallbacksAreAllInvoked(t *testing.T) {
	var sessionID [heartbeatSessionIDSize]byte
	sessionID[0] = 0x44

	conn1, peer1 := net.Pipe()
	defer conn1.Close()
	defer peer1.Close()
	conn2, peer2 := net.Pipe()
	defer conn2.Close()
	defer peer2.Close()

	var cancelled1 atomic.Bool
	var cancelled2 atomic.Bool
	_, unregister1 := registerHeartbeatConnection(sessionID, conn1, func() { cancelled1.Store(true) })
	_, unregister2 := registerHeartbeatConnection(sessionID, conn2, func() { cancelled2.Store(true) })
	defer unregister1()
	defer unregister2()

	closeHeartbeatGroup(sessionID)

	if !cancelled1.Load() || !cancelled2.Load() {
		t.Fatal("not all streams in the heartbeat group were cancelled")
	}
}
