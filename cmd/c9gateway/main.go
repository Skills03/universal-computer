package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/Skills03/universal-computer/internal/gateway"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8787", "listen address")
	data := flag.String("data", "c9-gateway-data", "gateway state directory")
	flag.Parse()
	if err := os.MkdirAll(*data, 0o700); err != nil {
		log.Fatal(err)
	}
	signingKey, err := key(filepath.Join(*data, "signing.key"))
	if err != nil {
		log.Fatal(err)
	}
	adminKey, err := key(filepath.Join(*data, "admin.key"))
	if err != nil {
		log.Fatal(err)
	}
	credentials, err := gateway.NewCredentialManager(signingKey)
	if err != nil {
		log.Fatal(err)
	}
	audit, err := gateway.NewAuditLog(filepath.Join(*data, "audit"))
	if err != nil {
		log.Fatal(err)
	}
	policy := gateway.NewPolicy([]gateway.Rule{
		{Tool: "read", Resource: "*", Effect: gateway.Allow},
		{Tool: "write", Resource: "*", Effect: gateway.Allow},
		{Tool: "fetch", Resource: "*", Effect: gateway.Approve},
		{Tool: "email", Resource: "*", Effect: gateway.Approve},
		{Tool: "shell", Resource: "*", Effect: gateway.Deny},
	})
	router := gateway.New(credentials, policy, audit)
	workspace := filepath.Join(*data, "workspaces")
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		log.Fatal(err)
	}
	router.Register("read", gateway.WorkspaceTool{Root: workspace})
	router.Register("write", gateway.WorkspaceTool{Root: workspace})
	allowedHosts := map[string]bool{}
	for _, host := range strings.Split(os.Getenv("C9_FETCH_HOSTS"), ",") {
		if host != "" {
			allowedHosts[host] = true
		}
	}
	router.Register("fetch", gateway.FetchTool{AllowHosts: allowedHosts})
	router.Register("shell", gateway.ShellTool{Root: workspace})
	log.Printf("gateway listening on %s; admin key stored in %s", *addr, filepath.Join(*data, "admin.key"))
	log.Fatal(http.ListenAndServe(*addr, gateway.NewServer(router, string(adminKey))))
}

func key(path string) ([]byte, error) {
	if value := os.Getenv("C9_GATEWAY_KEY"); value != "" && filepath.Base(path) == "signing.key" {
		return []byte(value), nil
	}
	if value := os.Getenv("C9_ADMIN_KEY"); value != "" && filepath.Base(path) == "admin.key" {
		return []byte(value), nil
	}
	if existing, err := os.ReadFile(path); err == nil {
		return existing, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	value, err := gateway.RandomKey()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, value, 0o600); err != nil {
		return nil, err
	}
	return value, nil
}
