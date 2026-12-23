package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

func TestDirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.MkdirAll("plugins/key-model-access", 0700); err != nil {
		t.Fatal(err)
	}
	data := fmt.Sprintf(`{"%x":"开发助手"}`, sha256.Sum256([]byte("other-demo")))
	if err := os.WriteFile("plugins/key-model-access/names.json", []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	for _, valid := range []bool{true, false} {
		data := "access:\n  api-keys: [sample-long-123456789, other-demo, other-demo]\n"
		if !valid {
			data = "access: {}"
		}
		if err := os.WriteFile("config.yaml", []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		b, err := handleManagement([]byte(`{"Method":"GET","Path":"/v0/management/plugins/key-model-access/directory"}`))
		if err != nil {
			t.Fatal(err)
		}
		var e envelope
		var r managementResponse
		json.Unmarshal(b, &e)
		json.Unmarshal(e.Result, &r)
		if !valid {
			if r.StatusCode != 503 {
				t.Fatal(r.StatusCode)
			}
			continue
		}
		var keys []map[string]string
		json.Unmarshal(r.Body, &keys)
		if r.StatusCode != 200 || len(keys) != 2 || keys[0]["scope"] != callerScope("sample-long-123456789") || bytes.Contains(r.Body, []byte("sample-long")) || bytes.Contains(r.Body, []byte("other-demo")) {
			t.Fatal("directory", r.StatusCode, len(keys))
		}
		if keys[1]["name"] != "开发助手" || keys[0]["name"] != "" {
			t.Fatal("alias mismatch")
		}
	}
}
