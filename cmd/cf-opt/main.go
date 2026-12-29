package main

import (
	"fmt"
	"os"

	"cf-tunnel-kit/internal/config"
)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version" || os.Args[1] == "-v") {
		fmt.Printf("cf-opt %s (api v%d", config.AppVersion, config.APIVersion)
		if config.GitCommit != "" {
			fmt.Printf(", commit %s", config.GitCommit)
		}
		fmt.Println(")")
		return
	}
	fmt.Printf("cf-opt %s: core foundation (G1) ready; full CLI/server wiring pending G2-G4\n", config.AppVersion)
}
