package bridge

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSSHIdentityInterop(t *testing.T) {
	derive := func(token string) map[string]string {
		t.Helper()
		var output bytes.Buffer
		if err := SSHMaterial(strings.NewReader(`{"token":"`+token+`"}`), &output); err != nil {
			t.Fatal(err)
		}
		var result map[string]string
		if err := json.Unmarshal(output.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	first := derive("0123456789abcdefghij")
	second := derive("0123456789abcdefghij")
	other := derive("abcdefghij0123456789")
	if first["host_public"] != second["host_public"] || first["client_public"] != second["client_public"] {
		t.Fatal("identities are not stable")
	}
	if first["host_public"] == first["client_public"] || first["host_public"] == other["host_public"] {
		t.Fatal("identities not domain separated")
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("OpenSSH key parser not installed")
	}
	for _, role := range []string{"host", "client"} {
		block, _ := pem.Decode([]byte(first[role+"_private"]))
		if block == nil || block.Type != "OPENSSH PRIVATE KEY" {
			t.Fatal("invalid PEM")
		}
		if runtime.GOOS == "windows" {
			continue
		} // Unix 0600 permissions are checked on both Ubuntu CI versions.
		path := filepath.Join(t.TempDir(), "identity")
		if err := os.WriteFile(path, []byte(first[role+"_private"]), 0600); err != nil {
			t.Fatal(err)
		}
		// Windows OpenSSH checks ACLs differently; Linux CI verifies permissions and parsing.
		output, err := exec.Command(keygen, "-y", "-f", path).CombinedOutput()
		if err != nil {
			t.Fatalf("OpenSSH rejected generated key: %s: %v", output, err)
		}
		if !strings.HasPrefix(strings.TrimSpace(string(output)), first[role+"_public"]) {
			t.Fatal("private/public key mismatch")
		}
	}
}

func TestSSHRejectsWrongLength(t *testing.T) {
	if SSHMaterial(strings.NewReader(`{"token":"short"}`), &bytes.Buffer{}) == nil {
		t.Fatal("short key accepted")
	}
}
