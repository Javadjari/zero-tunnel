package bridge

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNamedKeyAuthAndRevocation(t *testing.T) {
	c := Config{Token: strings.Repeat("r", 20), APIKeys: []APIKey{{ID: "aaaaaaaaaaaa", Name: "Iran", Token: strings.Repeat("k", 20), SSHPort: 45000}}}
	check := func(token string, want int) {
		t.Helper()
		r := httptest.NewRequest("GET", "/v1/exits", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		foreignHandler(c).ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("authentication status %d, wanted %d", w.Code, want)
		}
		if strings.Contains(w.Body.String(), token) {
			t.Fatal("credential disclosed in API response")
		}
	}
	check(c.Token, http.StatusOK)
	check(c.APIKeys[0].Token, http.StatusOK)
	revoked := c.APIKeys[0].Token
	c.APIKeys = nil
	check(revoked, http.StatusUnauthorized)
	check(c.Token, http.StatusOK)
}
