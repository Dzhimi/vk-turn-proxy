package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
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

func TestCloseHeartbeatGroupCancelsAllRegisteredStreams(t *testing.T) {
	var sessionID [heartbeatSessionIDSize]byte
	sessionID[0] = 0x42

	conn1, peer1 := net.Pipe()
	defer conn1.Close()
	defer peer1.Close()
	conn2, peer2 := net.Pipe()
	defer conn2.Close()
	defer peer2.Close()

	var cancelled1 atomic.Bool
	var cancelled2 atomic.Bool
	unregister1 := registerHeartbeatConnection(sessionID, conn1, func() { cancelled1.Store(true) })
	unregister2 := registerHeartbeatConnection(sessionID, conn2, func() { cancelled2.Store(true) })
	defer unregister1()
	defer unregister2()

	closeHeartbeatGroup(sessionID)

	if !cancelled1.Load() || !cancelled2.Load() {
		t.Fatal("not all streams in the heartbeat group were cancelled")
	}
}
