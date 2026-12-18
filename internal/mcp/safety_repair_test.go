package mcp

import (
	"strings"
	"testing"
)

func TestRepairHandoffPreservesValidatedIdentifiersAndImageDigest(t *testing.T) {
	digest := strings.Repeat("a1b2c3d4", 8)
	patch := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n  namespace: prod\nspec:\n  template:\n    spec:\n      containers:\n      - name: api\n        image: example.org/api@sha256:" + digest + "\n"
	uid := "11111111-2222-3333-4444-555555555555"
	id := strings.Repeat("1234abcd", 4)
	value := map[string]any{"patch": patch, "patchSHA256": digest, "targetUID": uid, "verificationID": id, "previewID": id, "password": "private"}
	safe, _, err := safeRepairResult(value)
	if err != nil {
		t.Fatal(err)
	}
	got := safe.(map[string]any)
	for key, want := range map[string]string{"patch": patch, "patchSHA256": digest, "targetUID": uid, "verificationID": id, "previewID": id} {
		if got[key] != want {
			t.Errorf("%s changed in handoff: %v", key, got[key])
		}
	}
	if got["password"] == "private" {
		t.Fatal("password was exposed")
	}
}

func TestRepairManifestRejectsSecretLiterals(t *testing.T) {
	patch := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n      containers:\n      - name: api\n        env:\n        - name: DB_PASSWORD\n          value: hunter2\n"
	if safeRepairManifest(patch) {
		t.Fatal("secret literal accepted")
	}
}
