package apitest

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

type DependencyStatus struct {
	Name          string `json:"name"`
	Available     bool   `json:"available"`
	NetworkTested bool   `json:"network_tested"`
}

// DependencyInventory resolves installed driver paths without importing clients,
// opening sockets, loading a credential chain, or connecting to any service.
func DependencyInventory(parent context.Context, dataDir string) []DependencyStatus {
	cfg, err := LoadConfig(dataDir)
	if err != nil {
		return nil
	}
	modules := []string{"pg", "mysql2", "mongodb", "redis", "mssql", "mqtt", "amqplib", "kafkajs", "@grpc/grpc-js", "@aws-sdk/client-cloudtrail"}
	result := make([]DependencyStatus, len(modules))
	for i, name := range modules {
		result[i] = DependencyStatus{Name: name}
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	script := `const {createRequire}=require('node:module');const r=createRequire(process.argv[1]);const names=JSON.parse(process.argv[2]);process.stdout.write(JSON.stringify(names.map(name=>{try{r.resolve(name);return true}catch{return false}})));`
	rawNames, _ := json.Marshal(modules)
	command := exec.CommandContext(ctx, cfg.Node, "-e", script, filepath.Join(dataDir, "runtime", "apitest", "package.json"), string(rawNames))
	// Resolve only trusted package paths; Node preload flags must not execute here.
	for _, entry := range os.Environ() {
		if len(entry) >= 13 && entry[:13] == "NODE_OPTIONS=" {
			continue
		}
		command.Env = append(command.Env, entry)
	}
	raw, err := command.Output()
	if err != nil {
		return result
	}
	var states []bool
	if json.Unmarshal(raw, &states) != nil || len(states) != len(result) {
		return result
	}
	for i, available := range states {
		result[i].Available = available
	}
	return result
}
