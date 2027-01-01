package hsm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeCredentials writes a new certificate and its private key to the folder.
func writeCredentials(t *testing.T, folder, name string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	private, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	write := func(file, kind string, content []byte) {
		block := pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: content})
		require.NoError(t, os.WriteFile(filepath.Join(folder, file), block, 0o600))
	}
	write(name+".crt", "CERTIFICATE", certificate)
	write(name+".key", "PRIVATE KEY", private)
}

// fakeHSM gives sessions to clients with a certificate that it trusts.
type fakeHSM struct {
	url    string
	folder string

	mu             sync.Mutex
	requests       []string
	sessions       int
	valid          map[string]bool
	knowsTheClient bool
	knowsSessions  bool
	expiresIn      int
}

func startFakeHSM(t *testing.T) *fakeHSM {
	hsm := &fakeHSM{
		folder:         t.TempDir(),
		valid:          make(map[string]bool),
		knowsTheClient: true,
		knowsSessions:  true,
		expiresIn:      3600,
	}
	writeCredentials(t, hsm.folder, "server")
	writeCredentials(t, hsm.folder, "client")
	// The server trusts the certificate of the client.
	config, err := LoadTLSConfig(hsm.path("server.crt"), hsm.path("server.key"), hsm.path("client.crt"))
	require.NoError(t, err)
	config.ClientCAs = config.RootCAs
	config.ClientAuth = tls.RequireAndVerifyClientCert
	server := httptest.NewUnstartedServer(hsm)
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	hsm.url = "https://localhost:" + server.URL[len("https://127.0.0.1:"):]
	return hsm
}

func (hsm *fakeHSM) path(name string) string {
	return filepath.Join(hsm.folder, name)
}

func (hsm *fakeHSM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hsm.mu.Lock()
	defer hsm.mu.Unlock()
	session := r.Header.Get("Authorization")
	hsm.requests = append(hsm.requests, fmt.Sprintf("%s %s %s", r.Method, r.URL.Path, session))
	switch {
	case r.URL.Path == "/health":
		fmt.Fprint(w, `{"status": "ok"}`)
	case r.URL.Path == "/auth/login" && hsm.knowsTheClient:
		hsm.sessions++
		token := fmt.Sprintf("session-%d:secret", hsm.sessions)
		hsm.valid["Bearer "+token] = hsm.knowsSessions
		fmt.Fprintf(w, `{"token": "%s", "expires_in": %d}`, token, hsm.expiresIn)
	case hsm.valid[session]:
		fmt.Fprint(w, `{"keys": [], "total": 0}`)
	default:
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error": "AUTH_FAILED", "message": "Authentication failed"}`)
	}
}

func (hsm *fakeHSM) forgetSessions() {
	hsm.mu.Lock()
	defer hsm.mu.Unlock()
	hsm.valid = make(map[string]bool)
}

func (hsm *fakeHSM) client(t *testing.T) *Client {
	config, err := LoadTLSConfig(hsm.path("client.crt"), hsm.path("client.key"), hsm.path("server.crt"))
	require.NoError(t, err)
	return NewClient(ClientConfig{BaseURL: hsm.url, TLS: config})
}

func listKeys(client *Client) error {
	_, err := client.ListKeys(context.Background(), nil)
	return err
}

func TestSignsInBeforeTheFirstRequest(t *testing.T) {
	hsm := startFakeHSM(t)
	client := hsm.client(t)
	assert.False(t, client.IsAuthenticated())
	_, err := client.Health(context.Background())
	require.NoError(t, err)
	require.NoError(t, listKeys(client))
	require.NoError(t, listKeys(client))
	assert.True(t, client.IsAuthenticated())
	assert.Equal(t, []string{
		"GET /health ",
		"POST /auth/login ",
		"GET /keys Bearer session-1:secret",
		"GET /keys Bearer session-1:secret",
	}, hsm.requests)
}

func TestRequestsAtTheSameTimeShareASignIn(t *testing.T) {
	hsm := startFakeHSM(t)
	client := hsm.client(t)
	for round := 1; round <= 2; round++ {
		var requests sync.WaitGroup
		for i := 0; i < 10; i++ {
			requests.Add(1)
			go func() {
				defer requests.Done()
				assert.NoError(t, listKeys(client))
			}()
		}
		requests.Wait()
		assert.Equal(t, round, hsm.sessions)
		hsm.forgetSessions()
	}
}

func TestSignsInAgainBeforeTheSessionEnds(t *testing.T) {
	hsm := startFakeHSM(t)
	client := hsm.client(t)
	require.NoError(t, listKeys(client))
	left := time.Until(client.tokenManager.renewAt)
	assert.InDelta(t, 3240, left.Seconds(), 60)

	client.tokenManager.renewAt = time.Now()
	require.NoError(t, listKeys(client))
	require.NoError(t, listKeys(client))
	assert.Equal(t, 2, hsm.sessions)
}

func TestSignsInAgainIfTheServerForgetsTheSession(t *testing.T) {
	hsm := startFakeHSM(t)
	client := hsm.client(t)
	client.SetCredentials("old", "secret")
	require.NoError(t, listKeys(client))
	hsm.forgetSessions()
	require.NoError(t, listKeys(client))
	assert.Equal(t, []string{
		"GET /keys Bearer old:secret",
		"POST /auth/login ",
		"GET /keys Bearer session-1:secret",
		"GET /keys Bearer session-1:secret",
		"POST /auth/login ",
		"GET /keys Bearer session-2:secret",
	}, hsm.requests)
}

func TestGivesUpIfANewSessionIsRefusedToo(t *testing.T) {
	hsm := startFakeHSM(t)
	hsm.knowsSessions = false
	var refused *AuthenticationError
	assert.ErrorAs(t, listKeys(hsm.client(t)), &refused)
	assert.Equal(t, []string{
		"POST /auth/login ",
		"GET /keys Bearer session-1:secret",
		"POST /auth/login ",
		"GET /keys Bearer session-2:secret",
	}, hsm.requests)
}

func TestARefusedSignInFailsTheRequest(t *testing.T) {
	hsm := startFakeHSM(t)
	hsm.knowsTheClient = false
	client := hsm.client(t)
	var refused *AuthenticationError
	assert.ErrorAs(t, listKeys(client), &refused)
	assert.False(t, client.IsAuthenticated())
	assert.Equal(t, []string{"POST /auth/login "}, hsm.requests)
}

func TestACancelledRequestDoesNotWaitForASignIn(t *testing.T) {
	hsm := startFakeHSM(t)
	client := hsm.client(t)
	client.signingIn <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := client.ListKeys(ctx, nil)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, hsm.requests)

	<-client.signingIn
	assert.NoError(t, listKeys(client))
}

func TestServerAndClientCheckEachOther(t *testing.T) {
	hsm := startFakeHSM(t)
	load := func(name, ca string) *tls.Config {
		config, err := LoadTLSConfig(hsm.path(name+".crt"), hsm.path(name+".key"), ca)
		require.NoError(t, err)
		return config
	}
	withoutCertificate := load("client", hsm.path("server.crt"))
	withoutCertificate.Certificates = nil
	for _, config := range []*tls.Config{
		load("client", hsm.path("client.crt")),
		load("client", ""),
		load("server", hsm.path("server.crt")),
		withoutCertificate,
	} {
		var failed *NetworkError
		err := listKeys(NewClient(ClientConfig{BaseURL: hsm.url, TLS: config}))
		assert.ErrorAs(t, err, &failed)
	}
	assert.Empty(t, hsm.requests)
}

func TestAMistakeInTheTLSConfigIsAnError(t *testing.T) {
	hsm := startFakeHSM(t)
	certificate, key := hsm.path("client.crt"), hsm.path("client.key")
	for _, files := range [][3]string{
		{"missing.crt", key, ""},
		{certificate, hsm.path("server.key"), ""},
		{certificate, key, "missing.crt"},
		{certificate, key, key},
	} {
		_, err := LoadTLSConfig(files[0], files[1], files[2])
		assert.Error(t, err, files)
	}

	config, err := LoadTLSConfig(certificate, key, "")
	require.NoError(t, err)
	client := NewClient(ClientConfig{BaseURL: "http://localhost", TLS: config})
	assert.ErrorContains(t, listKeys(client), "needs a BaseURL with https://")
}
