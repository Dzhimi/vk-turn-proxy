package main

import (
	"bytes"
	"testing"
)

func TestHeartbeatPingAndPong(t *testing.T) {
	ping := make([]byte, heartbeatPacketSize)
	copy(ping, heartbeatMagic)
	ping[len(heartbeatMagic)] = heartbeatPingType
	copy(ping[len(heartbeatMagic)+1:], []byte{1, 2, 3, 4})

	if !isHeartbeatPing(ping) {
		t.Fatal("valid PING was not recognized")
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
		t.Fatal("PONG did not echo the PING sequence")
	}
}

func TestHeartbeatRejectsMalformedPing(t *testing.T) {
	valid := make([]byte, heartbeatPacketSize)
	copy(valid, heartbeatMagic)
	valid[len(heartbeatMagic)] = heartbeatPingType

	if isHeartbeatPing(valid[:len(valid)-1]) {
		t.Fatal("short packet was recognized as PING")
	}

	valid[0] ^= 0xff
	if isHeartbeatPing(valid) {
		t.Fatal("packet with invalid magic was recognized as PING")
	}
}
