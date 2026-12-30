package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"
	"path/filepath"

	"github.com/Skills03/universal-computer/internal/gateway"
)

func main() {
	out := flag.String("out", "reports", "report output directory")
	iterations := flag.Int("iterations", 100, "gateway actions per benchmark")
	flag.Parse()
	if err := os.MkdirAll(*out, 0o700); err != nil {
		log.Fatal(err)
	}
	report, err := gateway.RunPerformance(filepath.Join(*out, "work"), *iterations)
	if err != nil {
		log.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(*out, "security.json")); err == nil {
		var metrics gateway.SecurityMetrics
		if err := json.Unmarshal(data, &metrics); err != nil {
			log.Fatal(err)
		}
		report.Security = &metrics
	}
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*out, "gateway-report.json"), encoded, 0o600); err != nil {
		log.Fatal(err)
	}
	log.Print(string(encoded))
}
