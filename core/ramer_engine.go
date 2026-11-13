package ramer

import (
	"github.com/ramer-net/ramer-core/transport"
)

// StartTunnel is exported to Android Kotlin via gomobile to launch the client VPN engine.
func StartTunnel(tunFd int64, profileJSON string) error {
	return transport.StartTunnel(tunFd, profileJSON)
}

// StopTunnel cleanly stops the active Ramer client engine.
func StopTunnel() {
	transport.StopTunnel()
}

// GetStatsJSON returns tabular byte counters and active regime for the Android UI.
func GetStatsJSON() string {
	return transport.GetStatsJSON()
}

// Version returns the Ramer Go core version string.
func Version() string {
	return "1.0.0"
}
