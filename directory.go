package main

import (
	"gopkg.in/yaml.v3"
	"io"
	"os"
	"strings"
)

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
		rows = append(rows, map[string]string{"scope": scope, "mask": mask})
	}
	return managementJSON(200, rows)
}
