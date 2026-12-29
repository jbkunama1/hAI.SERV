//go:build !linux

package agent

import (
	"errors"
	"net"
)

// hAI.SERV läuft nur auf Linux; auf anderen Systemen wird jede Verbindung abgelehnt.
func peerUID(*net.UnixConn) (uint32, error) {
	return ^uint32(0), errors.New("nur unter Linux unterstützt")
}
