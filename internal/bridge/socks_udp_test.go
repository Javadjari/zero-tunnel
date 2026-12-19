package bridge

import (
    "bytes"
    "strings"
    "testing"
)

func TestSOCKSUDPDatagramRoundTrip(t *testing.T) {
    for _, target := range []string{"8.8.8.8:53", "[2001:4860:4860::8888]:53", "dns.example:5353"} {
        payload := []byte{0, 1, 2, 3, 255}
        encoded, err := encodeSOCKSUDPDatagram(target, payload)
        if err != nil { t.Fatalf("%s encode: %v", target, err) }
        got, err := parseSOCKSUDPDatagram(encoded)
        if err != nil { t.Fatalf("%s parse: %v", target, err) }
        if got.Target != target || !bytes.Equal(got.Payload, payload) {
            t.Fatalf("roundtrip %s -> %s / %x", target, got.Target, got.Payload)
        }
    }
}

func TestSOCKSUDPDatagramRejectMalformed(t *testing.T) {
    good, err := encodeSOCKSUDPDatagram("8.8.8.8:53", []byte("test"))
    if err != nil { t.Fatal(err) }
    cases := [][]byte{
        nil, {0, 0, 0, 1}, {1, 0, 0, 1, 8, 8, 8, 8, 0, 53},
        {0, 0, 1, 1, 8, 8, 8, 8, 0, 53},
        {0, 0, 0, 9, 8, 8, 8, 8, 0, 53},
        {0, 0, 0, 3, 0, 0, 53},
        {0, 0, 0, 1, 8, 8, 8, 8, 0, 0},
        {0, 0, 0, 3, 1, 0, 0, 53},
        append([]byte(nil), good[:len(good)-3]...),
    }
    // Last case above may still be valid (a shorter payload), so test
    // only the definitely invalid headers.
    for i, packet := range cases[:len(cases)-1] {
        if _, err := parseSOCKSUDPDatagram(packet); err == nil {
            t.Fatalf("accepted malformed datagram %d", i)
        }
    }
    tooBig := bytes.Repeat([]byte{1}, maxSOCKSUDPPayload+1)
    if _, err := encodeSOCKSUDPDatagram("8.8.8.8:53", tooBig); err == nil {
        t.Fatal("accepted oversized payload")
    }
    if _, err := encodeSOCKSUDPDatagram("8.8.8.8:0", []byte{1}); err == nil {
        t.Fatal("accepted zero port")
    }
    if _, err := encodeSOCKSUDPDatagram(strings.Repeat("a", 256)+":53", []byte{1}); err == nil {
        t.Fatal("accepted overlong domain")
    }
}
