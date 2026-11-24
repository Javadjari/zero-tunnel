package bridge

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
)

// SSHMaterial derives domain-separated identities from a high-entropy shared key.
// OpenSSH handles the protocol; this only serializes its documented key format.
func SSHMaterial(input io.Reader, output io.Writer) error {
	var request struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(io.LimitReader(input, 4096)).Decode(&request); err != nil {
		return err
	}
	if len(request.Token) != 20 {
		return errors.New("SSH API key must be exactly 20 characters")
	}
	result := map[string]string{}
	for _, role := range []string{"host", "client"} {
		mac := hmac.New(sha256.New, []byte(request.Token))
		mac.Write([]byte("PoolBridge SSH " + role + " identity v1"))
		key := ed25519.NewKeyFromSeed(mac.Sum(nil))
		pub := key.Public().(ed25519.PublicKey)
		var public bytes.Buffer
		sshString(&public, []byte("ssh-ed25519"))
		sshString(&public, pub)
		result[role+"_public"] = "ssh-ed25519 " + base64.StdEncoding.EncodeToString(public.Bytes())
		var private bytes.Buffer
		check := make([]byte, 4)
		if _, err := rand.Read(check); err != nil {
			return err
		}
		private.Write(check)
		private.Write(check)
		sshString(&private, []byte("ssh-ed25519"))
		sshString(&private, pub)
		sshString(&private, key)
		sshString(&private, []byte("PoolBridge "+role))
		for n := byte(1); private.Len()%8 != 0; n++ {
			private.WriteByte(n)
		}
		var envelope bytes.Buffer
		envelope.WriteString("openssh-key-v1\x00")
		sshString(&envelope, []byte("none"))
		sshString(&envelope, []byte("none"))
		sshString(&envelope, nil)
		binary.Write(&envelope, binary.BigEndian, uint32(1))
		sshString(&envelope, public.Bytes())
		sshString(&envelope, private.Bytes())
		result[role+"_private"] = string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: envelope.Bytes()}))
	}
	return json.NewEncoder(output).Encode(result)
}

func sshString(b *bytes.Buffer, data []byte) {
	binary.Write(b, binary.BigEndian, uint32(len(data)))
	b.Write(data)
}
