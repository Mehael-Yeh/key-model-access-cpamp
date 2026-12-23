package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

func clientNames() map[string]string {
	f, err := os.Open("plugins/key-model-access/names.json")
	if err != nil {
		return nil
	}
	defer f.Close()
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	var names map[string]string
	if err != nil || len(data) > limit || json.Unmarshal(data, &names) != nil {
		return nil
	}
	return names
}

// Fixed CPA v8 deployment path. Never accept filenames or return parser details from this endpoint.
func clientDirectory() ([]byte, error) {
	unavailable := func() ([]byte, error) {
		return managementJSON(503, map[string]string{"error": "client directory unavailable"})
	}
	file, err := os.Open("config.yaml")
	if err != nil {
		return unavailable()
	}
	defer file.Close()
	const limit = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(raw) > limit {
		return unavailable()
	}
	var cfg struct {
		Access struct {
			Keys []string `yaml:"api-keys"`
		} `yaml:"access"`
	}
	if yaml.Unmarshal(raw, &cfg) != nil || cfg.Access.Keys == nil {
		return unavailable()
	}
	rows := make([]map[string]string, 0, len(cfg.Access.Keys))
	seen := map[string]bool{}
	names := clientNames()
	for _, key := range cfg.Access.Keys {
		key = strings.TrimSpace(key)
		if key == "" {
			return unavailable()
		}
		scope := callerScope(key)
		if seen[scope] {
			continue
		}
		seen[scope] = true
		mask := "••••••"
		if r := []rune(key); len(r) >= 16 {
			mask = string(r[:3]) + mask + string(r[len(r)-4:])
		}
		name := strings.TrimSpace(names[fmt.Sprintf("%x", sha256.Sum256([]byte(key)))])
		if len(name) > 512 || strings.Contains(name, key) {
			name = ""
		}
		rows = append(rows, map[string]string{"scope": scope, "mask": mask, "name": name})
	}
	return managementJSON(200, rows)
}
