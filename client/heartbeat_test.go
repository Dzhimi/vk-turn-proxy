package main

import (
	"encoding/binary"
	"testing"
)

func TestHeartbeatPingPongSequence(t *testing.T) {
	const sequence uint32 = 0x01020304
	ping := makeHeartbeatPing(sequence)

	if len(ping) != heartbeatPacketSize {
		t.Fatalf("PING length = %d, want %d", len(ping), heartbeatPacketSize)
	}
	if string(ping[:len(heartbeatMagic)]) != heartbeatMagic {
		t.Fatal("PING magic does not match")
	}
	if ping[len(heartbeatMagic)] != heartbeatPingType {
		t.Fatalf("PING type = %d, want %d", ping[len(heartbeatMagic)], heartbeatPingType)
	}
	if got := binary.BigEndian.Uint32(ping[len(heartbeatMagic)+1:]); got != sequence {
		t.Fatalf("PING sequence = %08x, want %08x", got, sequence)
	}

	pong := append([]byte(nil), ping...)
	pong[len(heartbeatMagic)] = heartbeatPongType
	got, ok := parseHeartbeatPong(pong)
	if !ok {
		t.Fatal("valid PONG was not recognized")
	}
	if got != sequence {
		t.Fatalf("PONG sequence = %08x, want %08x", got, sequence)
	}
}

func TestHeartbeatRejectsInvalidPong(t *testing.T) {
	ping := makeHeartbeatPing(7)
	if _, ok := parseHeartbeatPong(ping); ok {
		t.Fatal("PING was incorrectly recognized as PONG")
	}

	pong := append([]byte(nil), ping...)
	pong[len(heartbeatMagic)] = heartbeatPongType
	if _, ok := parseHeartbeatPong(pong[:len(pong)-1]); ok {
		t.Fatal("short packet was recognized as PONG")
	}

	pong[0] ^= 0xff
	if _, ok := parseHeartbeatPong(pong); ok {
		t.Fatal("packet with invalid magic was recognized as PONG")
	}
}
