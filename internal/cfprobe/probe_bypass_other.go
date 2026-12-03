//go:build !windows

package cfprobe

import (
	"context"
	"net"
	"time"
)

func probeResolveHost(context.Context, string) (string, bool, error) {
	return "", false, nil
}

func probeDialTCP(context.Context, string, int, time.Duration) (net.Conn, bool, error) {
	return nil, false, nil
}

func probeICMP(string, time.Duration) (int, bool, error) {
	return 0, false, nil
}
