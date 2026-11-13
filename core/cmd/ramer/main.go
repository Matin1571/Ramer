package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/ramer-net/ramer-core"
)

func main() {
	profilePath := flag.String("config", "", "Path to Ramer JSON profile")
	flag.Parse()

	profileJSON := `{"mode":"masque-chaos","regime":"blackout","max_qps_per_resolver":8,"domestic_suffixes":[".ir"],"enforce_e2e_encryption":true,"anti_amplification_lock":true,"local_socks_addr":"127.0.0.1:10808"}`
	if *profilePath != "" {
		b, err := os.ReadFile(*profilePath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "failed reading config:", err)
			os.Exit(1)
		}
		profileJSON = string(b)
	}

	if err := ramer.StartTunnel(1, profileJSON); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer ramer.StopTunnel()
	fmt.Println("Ramer Client v1.0.0 running:", ramer.GetStatsJSON())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
}
