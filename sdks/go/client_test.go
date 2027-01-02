package hsm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestNewClient(t *testing.T) {
	client := NewClient(ClientConfig{
		BaseURL:      "https://hsm.example.com",
		SessionID:    "test-session",
		SessionToken: "test-token",
	})

	assert.NotNil(t, client)
	assert.Equal(t, "https://hsm.example.com", client.baseURL)
}

func TestClientTrimsTrailingSlash(t *testing.T) {
	client := NewClient(ClientConfig{
		BaseURL: "https://hsm.example.com/",
	})

	assert.Equal(t, "https://hsm.example.com", client.baseURL)
}

func TestIsAuthenticated(t *testing.T) {
	client := NewClient(ClientConfig{
		BaseURL:      "https://hsm.example.com",
		SessionID:    "test-session",
		SessionToken: "test-token",
	})

	assert.True(t, client.IsAuthenticated())
}

func TestIsNotAuthenticated(t *testing.T) {
	client := NewClient(ClientConfig{
		BaseURL: "https://hsm.example.com",
	})

	assert.False(t, client.IsAuthenticated())
}

func TestClearCredentials(t *testing.T) {
	client := NewClient(ClientConfig{
		BaseURL:      "https://hsm.example.com",
		SessionID:    "test-session",
		SessionToken: "test-token",
	})

	client.ClearCredentials()
	assert.False(t, client.IsAuthenticated())
}

func TestSetCredentials(t *testing.T) {
	client := NewClient(ClientConfig{
		BaseURL: "https://hsm.example.com",
	})

	client.SetCredentials("new-session", "new-token")
	assert.True(t, client.IsAuthenticated())
}

func TestCircuitBreakerState(t *testing.T) {
	client := NewClient(ClientConfig{
		BaseURL: "https://hsm.example.com",
	})

	assert.Equal(t, "closed", client.CircuitState())
}

// clientFor returns a client that does not retry, connected to a test server.
// The server answers for key-1 with its metadata, and for any other key with
// status. A status of 0 leaves the request unanswered.
func clientFor(t *testing.T, status int) *Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/keys/key-1":
			_, _ = w.Write([]byte(`{"key_id":"key-1"}`))
		case status == 0:
			<-r.Context().Done()
		default:
			w.WriteHeader(status)
		}
	}))
	t.Cleanup(server.Close)
	return NewClient(ClientConfig{BaseURL: server.URL, Retry: &RetryConfig{}})
}

func TestCircuitOpensAfterServerErrors(t *testing.T) {
	for _, status := range []int{408, 500, 502, 503, 504} {
		client := clientFor(t, status)
		for i := 0; i < 5; i++ {
			_, err := client.GetKey(context.Background(), "bad")
			assert.Error(t, err)
		}
		assert.Equal(t, "open", client.CircuitState(), "status %d", status)
	}
}

func TestCircuitStaysClosedAfterOtherErrorAnswers(t *testing.T) {
	for _, status := range []int{400, 401, 403, 404, 409, 429, 501} {
		client := clientFor(t, status)
		for i := 0; i < 5; i++ {
			_, err := client.GetKey(context.Background(), "bad")
			assert.Error(t, err)
		}
		assert.Equal(t, "closed", client.CircuitState(), "status %d", status)
		exists, err := client.Keys.Exists(context.Background(), "key-1")
		assert.NoError(t, err, "status %d", status)
		assert.True(t, exists, "status %d", status)
	}
}

func TestCircuitOpensAfterTimeouts(t *testing.T) {
	client := clientFor(t, 0)
	client.httpClient.Timeout = 10 * time.Millisecond
	for i := 0; i < 5; i++ {
		_, err := client.GetKey(context.Background(), "bad")
		assert.ErrorContains(t, err, "Client.Timeout exceeded")
	}
	assert.Equal(t, "open", client.CircuitState())
}

func TestCircuitOpensAfterDeadlines(t *testing.T) {
	client := clientFor(t, 0)
	for i := 0; i < 5; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
		_, err := client.GetKey(ctx, "bad")
		cancel()
		assert.ErrorIs(t, err, context.DeadlineExceeded)
	}
	assert.Equal(t, "open", client.CircuitState())
}

func TestCircuitStaysClosedAfterCancelledCalls(t *testing.T) {
	client := clientFor(t, 0)
	for i := 0; i < 5; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(10*time.Millisecond, cancel)
		_, err := client.GetKey(ctx, "bad")
		assert.ErrorIs(t, err, context.Canceled)
	}
	assert.Equal(t, "closed", client.CircuitState())
}

func TestHalfOpenCircuitClosesOnErrorAnswers(t *testing.T) {
	breaker := NewCircuitBreaker(1, 0, 2)
	breaker.RecordFailure()
	assert.True(t, breaker.CanRequest())
	assert.Equal(t, "half-open", breaker.State())
	breaker.recordStatus(404)
	breaker.recordStatus(404)
	assert.Equal(t, "closed", breaker.State())
}

func TestExistsSaysNoOnlyForAnUnknownKey(t *testing.T) {
	client := clientFor(t, 404)
	exists, err := client.Keys.Exists(context.Background(), "missing")
	assert.NoError(t, err)
	assert.False(t, exists)
}

func TestExistsReturnsOtherErrorAnswers(t *testing.T) {
	for _, status := range []int{400, 401, 403, 408, 429, 500, 503} {
		client := clientFor(t, status)
		_, err := client.Keys.Exists(context.Background(), "bad")
		assert.Error(t, err, "status %d", status)
	}
}

func TestExistsReturnsNetworkErrors(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()
	client := NewClient(ClientConfig{BaseURL: server.URL, Retry: &RetryConfig{}})
	_, err := client.Keys.Exists(context.Background(), "key-1")
	var network *NetworkError
	assert.ErrorAs(t, err, &network)
}

func TestListKeysReachesTheNextPage(t *testing.T) {
	var sent []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent = append(sent, r.URL.String())
		answer := `{"keys":[{"key_id":"key-1"}],"total":2,"next_cursor":"cur2"}`
		if r.URL.Query().Has("cursor") {
			answer = `{"keys":[{"key_id":"key-2"}],"total":2}`
		}
		_, _ = w.Write([]byte(answer))
	}))
	defer server.Close()
	client := NewClient(ClientConfig{BaseURL: server.URL})

	var ids []string
	options := ListKeysOptions{Namespace: "ns", Limit: 1, State: KeyStateInactive}
	for {
		page, err := client.Keys.List(context.Background(), &options)
		if !assert.NoError(t, err) {
			return
		}
		for _, key := range page.Keys {
			ids = append(ids, key.KeyID)
		}
		if page.NextCursor == "" {
			break
		}
		options.Cursor = page.NextCursor
	}

	assert.Equal(t, []string{"key-1", "key-2"}, ids)
	assert.Equal(t, []string{
		"/keys?limit=1&namespace=ns&state=INACTIVE",
		"/keys?cursor=cur2&limit=1&namespace=ns&state=INACTIVE",
	}, sent)
}

func TestAuditLogFiltersHaveTheNamesThatTheServerKnows(t *testing.T) {
	var sent *url.URL
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent = r.URL
		_, _ = w.Write([]byte(`{"entries":[],"total":0}`))
	}))
	defer server.Close()
	client := NewClient(ClientConfig{BaseURL: server.URL})

	start := time.Date(2026, 1, 1, 0, 0, 0, 123456789, time.UTC)
	end := time.Date(2026, 2, 1, 0, 0, 0, 0, time.FixedZone("", 3600))
	_, err := client.GetAuditLog(context.Background(), &AuditLogOptions{
		Namespace: "ns",
		StartTime: &start,
		EndTime:   &end,
		UserID:    "svc/a&b",
		Operation: "sign",
		Limit:     10,
		Cursor:    "42",
	})

	assert.NoError(t, err)
	assert.Equal(t, "/audit", sent.Path)
	assert.Equal(t, url.Values{
		"namespace": {"ns"},
		"start":     {"2026-01-01T00:00:00.123456789Z"},
		"end":       {"2026-02-01T00:00:00+01:00"},
		"actor":     {"svc/a&b"},
		"operation": {"sign"},
		"limit":     {"10"},
		"cursor":    {"42"},
	}, sent.Query())
}

func TestOperationCount(t *testing.T) {
	client := NewClient(ClientConfig{
		BaseURL: "https://hsm.example.com",
	})

	assert.Equal(t, 0, client.OperationCount())
}

func TestCryptoToBase64(t *testing.T) {
	data := []byte("Hello")
	result := ToBase64(data)
	assert.Equal(t, "SGVsbG8=", result)
}

func TestCryptoFromBase64(t *testing.T) {
	result, err := FromBase64("SGVsbG8=")
	assert.NoError(t, err)
	assert.Equal(t, []byte("Hello"), result)
}

func TestIsBase64Valid(t *testing.T) {
	assert.True(t, IsBase64("SGVsbG8="))
	assert.True(t, IsBase64(""))
	assert.True(t, IsBase64("YWJj"))
}

func TestIsBase64Invalid(t *testing.T) {
	assert.False(t, IsBase64("Hello"))
	assert.False(t, IsBase64("abc"))
}

func TestAuthenticationError(t *testing.T) {
	err := NewAuthenticationError("Invalid credentials")
	assert.Equal(t, 401, err.StatusCode)
	assert.Equal(t, "AUTHENTICATION_FAILED", err.Code)
	assert.Contains(t, err.Error(), "Invalid credentials")
}

func TestNotFoundError(t *testing.T) {
	err := NewNotFoundError("Key", "key-123")
	assert.Equal(t, 404, err.StatusCode)
	assert.Equal(t, "Key", err.Resource)
	assert.Equal(t, "key-123", err.ResourceID)
	assert.Contains(t, err.Error(), "Key not found: key-123")
}

func TestRateLimitError(t *testing.T) {
	err := NewRateLimitError("Too many requests", 60)
	assert.Equal(t, 429, err.StatusCode)
	assert.Equal(t, 60, err.RetryAfter)
}

func TestNetworkError(t *testing.T) {
	cause := assert.AnError
	err := NewNetworkError("Connection refused", cause)
	assert.Equal(t, "NETWORK_ERROR", err.Code)
	assert.Equal(t, cause, err.Unwrap())
}

func TestDefaultRetryConfig(t *testing.T) {
	config := DefaultRetryConfig()
	assert.Equal(t, 3, config.MaxRetries)
	assert.Equal(t, 100*time.Millisecond, config.BaseDelay)
	assert.Equal(t, 5*time.Second, config.MaxDelay)
	assert.Contains(t, config.RetryOnStatus, 429)
}
