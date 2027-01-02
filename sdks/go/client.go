package hsm

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Client is the HSM client for interacting with the HSM server.
type Client struct {
	baseURL        string
	httpClient     *http.Client
	headers        map[string]string
	tokenManager   *TokenManager
	circuitBreaker *CircuitBreaker
	retryStrategy  *RetryStrategy
	signsIn        bool          // whether the client has a certificate
	signingIn      chan struct{} // holds a value while a request signs in
	Keys           *KeyManager
}

// NewClient creates a new HSM client.
func NewClient(config ClientConfig) *Client {
	if config.Timeout == 0 {
		config.Timeout = 30 * time.Second
	}
	if config.Headers == nil {
		config.Headers = make(map[string]string)
	}

	baseURL := strings.TrimSuffix(config.BaseURL, "/")

	httpClient := &http.Client{
		Timeout: config.Timeout,
	}
	signsIn := false
	if config.TLS != nil {
		httpClient.Transport = &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			TLSClientConfig:     config.TLS.Clone(),
			TLSHandshakeTimeout: 10 * time.Second,
			IdleConnTimeout:     90 * time.Second,
			ForceAttemptHTTP2:   true,
		}
		signsIn = len(config.TLS.Certificates) > 0 || config.TLS.GetClientCertificate != nil
	}

	client := &Client{
		baseURL:        baseURL,
		httpClient:     httpClient,
		headers:        config.Headers,
		tokenManager:   NewTokenManager(config.SessionID, config.SessionToken),
		circuitBreaker: NewCircuitBreaker(5, 30*time.Second, 2),
		retryStrategy:  NewRetryStrategy(config.Retry),
		signsIn:        signsIn,
		signingIn:      make(chan struct{}, 1),
	}

	client.Keys = &KeyManager{client: client}
	return client
}

// LoadTLSConfig reads the settings of a client that signs in with a certificate.
// The PEM files have the certificate of the client, its private key, and the
// authorities that may issue the certificate of the server. Without a caFile
// (""), these are the authorities that the system trusts.
func LoadTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	config := &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS12,
	}
	if caFile != "" {
		authorities, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(authorities) {
			return nil, fmt.Errorf("%s has no certificate in PEM format", caFile)
		}
	}
	return config, nil
}

// TokenManager handles session tokens.
type TokenManager struct {
	mu             sync.RWMutex
	sessionID      string
	sessionToken   string
	renewAt        time.Time // zero if the end of the session is unknown
	operationCount int
	maxOperations  int
}

// NewTokenManager creates a new TokenManager.
func NewTokenManager(sessionID, sessionToken string) *TokenManager {
	return &TokenManager{
		sessionID:     sessionID,
		sessionToken:  sessionToken,
		maxOperations: 900,
	}
}

// SetCredentials sets new credentials.
func (tm *TokenManager) SetCredentials(sessionID, sessionToken string) {
	tm.setSession(sessionID, sessionToken, time.Time{})
}

func (tm *TokenManager) setSession(sessionID, sessionToken string, renewAt time.Time) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.sessionID = sessionID
	tm.sessionToken = sessionToken
	tm.renewAt = renewAt
	tm.operationCount = 0
}

// endsSoon checks if it is time for a new session.
func (tm *TokenManager) endsSoon() bool {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	return !tm.renewAt.IsZero() && !time.Now().Before(tm.renewAt)
}

// ClearCredentials clears credentials.
func (tm *TokenManager) ClearCredentials() {
	tm.setSession("", "", time.Time{})
}

// IsAuthenticated checks if authenticated.
func (tm *TokenManager) IsAuthenticated() bool {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	return tm.sessionID != "" && tm.sessionToken != ""
}

// GetAuthorizationHeader returns the authorization header value.
func (tm *TokenManager) GetAuthorizationHeader() string {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	if tm.sessionID == "" || tm.sessionToken == "" {
		return ""
	}
	return fmt.Sprintf("Bearer %s:%s", tm.sessionID, tm.sessionToken)
}

// IncrementOperationCount increments the operation count.
func (tm *TokenManager) IncrementOperationCount() bool {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.operationCount++
	return tm.operationCount >= tm.maxOperations
}

// OperationCount returns the current operation count.
func (tm *TokenManager) OperationCount() int {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	return tm.operationCount
}

// CircuitBreaker implements the circuit breaker pattern.
type CircuitBreaker struct {
	mu               sync.Mutex
	state            string
	failureCount     int
	lastFailureTime  time.Time
	successCount     int
	failureThreshold int
	recoveryTimeout  time.Duration
	successThreshold int
}

// NewCircuitBreaker creates a new CircuitBreaker.
func NewCircuitBreaker(failureThreshold int, recoveryTimeout time.Duration, successThreshold int) *CircuitBreaker {
	return &CircuitBreaker{
		state:            "closed",
		failureThreshold: failureThreshold,
		recoveryTimeout:  recoveryTimeout,
		successThreshold: successThreshold,
	}
}

// CanRequest checks if a request should be allowed.
func (cb *CircuitBreaker) CanRequest() bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	if cb.state == "closed" {
		return true
	}

	if cb.state == "open" {
		if time.Since(cb.lastFailureTime) >= cb.recoveryTimeout {
			cb.state = "half-open"
			cb.successCount = 0
			return true
		}
		return false
	}

	return true
}

// RecordSuccess records a successful request.
func (cb *CircuitBreaker) RecordSuccess() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	if cb.state == "half-open" {
		cb.successCount++
		if cb.successCount >= cb.successThreshold {
			cb.state = "closed"
			cb.failureCount = 0
		}
	} else if cb.state == "closed" {
		cb.failureCount = 0
	}
}

// RecordFailure records a failed request.
func (cb *CircuitBreaker) RecordFailure() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.failureCount++
	cb.lastFailureTime = time.Now()

	if cb.state == "half-open" {
		cb.state = "open"
	} else if cb.failureCount >= cb.failureThreshold {
		cb.state = "open"
	}
}

// recordStatus records an answer from the server. A timeout (408) or a server
// error counts as a failure. Any other answer, such as 404 or 429, shows that
// the server works. So does 501, which it gives for calls that it does not
// implement.
func (cb *CircuitBreaker) recordStatus(statusCode int) {
	if statusCode == 408 || (statusCode >= 500 && statusCode != 501) {
		cb.RecordFailure()
	} else {
		cb.RecordSuccess()
	}
}

// recordError records a request that got no answer. A request that the caller
// cancelled says nothing about the server, so it does not count.
func (cb *CircuitBreaker) recordError(err error) {
	if !errors.Is(err, context.Canceled) {
		cb.RecordFailure()
	}
}

// State returns the current state.
func (cb *CircuitBreaker) State() string {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	return cb.state
}

// Reset resets the circuit breaker.
func (cb *CircuitBreaker) Reset() {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.state = "closed"
	cb.failureCount = 0
	cb.successCount = 0
}

// RetryStrategy implements retry with exponential backoff.
type RetryStrategy struct {
	maxRetries    int
	baseDelay     time.Duration
	maxDelay      time.Duration
	jitter        float64
	retryOnStatus map[int]bool
}

// NewRetryStrategy creates a new RetryStrategy.
func NewRetryStrategy(config *RetryConfig) *RetryStrategy {
	if config == nil {
		config = DefaultRetryConfig()
	}

	statusMap := make(map[int]bool)
	for _, s := range config.RetryOnStatus {
		statusMap[s] = true
	}

	return &RetryStrategy{
		maxRetries:    config.MaxRetries,
		baseDelay:     config.BaseDelay,
		maxDelay:      config.MaxDelay,
		jitter:        config.Jitter,
		retryOnStatus: statusMap,
	}
}

// ShouldRetry checks if a status code should be retried.
func (rs *RetryStrategy) ShouldRetry(statusCode int, attempt int) bool {
	return attempt < rs.maxRetries && rs.retryOnStatus[statusCode]
}

// GetDelay calculates delay for next retry.
func (rs *RetryStrategy) GetDelay(attempt int) time.Duration {
	exponentialDelay := rs.baseDelay * time.Duration(1<<uint(attempt))
	if exponentialDelay > rs.maxDelay {
		exponentialDelay = rs.maxDelay
	}
	jitterAmount := time.Duration(float64(exponentialDelay) * rs.jitter * rand.Float64())
	return exponentialDelay + jitterAmount
}

// Sleep sleeps for the calculated delay.
func (rs *RetryStrategy) Sleep(ctx context.Context, attempt int) error {
	delay := rs.GetDelay(attempt)
	select {
	case <-time.After(delay):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// request makes a request. A client with a certificate signs in for it if necessary.
func (c *Client) request(ctx context.Context, method, path string, body interface{}) ([]byte, error) {
	if !c.signsIn || path == "/health" || path == "/ready" {
		return c.send(ctx, method, path, body, c.tokenManager.GetAuthorizationHeader(), 0)
	}

	session, err := c.session(ctx, "")
	if err != nil {
		return nil, err
	}
	answer, err := c.send(ctx, method, path, body, session, 0)
	var refused *AuthenticationError
	if !errors.As(err, &refused) {
		return answer, err
	}
	// The server may have forgotten the session, for example because of a restart.
	session, err = c.session(ctx, session)
	if err != nil {
		return nil, err
	}
	return c.send(ctx, method, path, body, session, 0)
}

// session returns the authorization header of a session, and signs in if there is
// none. refused is the header of a session that the server has refused, or "".
func (c *Client) session(ctx context.Context, refused string) (string, error) {
	// Requests that run at the same time share one sign-in.
	select {
	case c.signingIn <- struct{}{}:
		defer func() { <-c.signingIn }()
	case <-ctx.Done():
		return "", ctx.Err()
	}

	session := c.tokenManager.GetAuthorizationHeader()
	if session != "" && session != refused && !c.tokenManager.endsSoon() {
		return session, nil
	}
	if !strings.HasPrefix(strings.ToLower(c.baseURL), "https://") {
		return "", NewValidationError("a client certificate needs a BaseURL with https://", "BaseURL")
	}
	data, err := c.send(ctx, "POST", "/auth/login", nil, "", 0)
	if err != nil {
		return "", err
	}
	var answer struct {
		Token     string `json:"token"`
		ExpiresIn int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(data, &answer); err != nil {
		return "", err
	}
	id, token, _ := strings.Cut(answer.Token, ":")
	// Sign in again when a tenth of the time is left.
	lifetime := time.Duration(answer.ExpiresIn) * time.Second
	c.tokenManager.setSession(id, token, time.Now().Add(lifetime*9/10))
	return "Bearer " + answer.Token, nil
}

// send sends an HTTP request, and repeats it after temporary failures.
func (c *Client) send(ctx context.Context, method, path string, body interface{}, authorization string, attempt int) ([]byte, error) {
	if !c.circuitBreaker.CanRequest() {
		return nil, &BaseError{Message: "circuit breaker is open", Code: "CIRCUIT_OPEN"}
	}

	reqURL := c.baseURL + path

	var bodyReader io.Reader
	if body != nil {
		jsonBody, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(jsonBody)
	}

	req, err := http.NewRequestWithContext(ctx, method, reqURL, bodyReader)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}

	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.circuitBreaker.recordError(err)
		return nil, NewNetworkError(err.Error(), err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		c.circuitBreaker.recordError(err)
		return nil, err
	}
	c.circuitBreaker.recordStatus(resp.StatusCode)

	if resp.StatusCode >= 400 {
		var errorBody map[string]interface{}
		_ = json.Unmarshal(respBody, &errorBody)

		if c.retryStrategy.ShouldRetry(resp.StatusCode, attempt) {
			if err := c.retryStrategy.Sleep(ctx, attempt); err != nil {
				return nil, err
			}
			return c.send(ctx, method, path, body, authorization, attempt+1)
		}

		return nil, parseErrorResponse(resp.StatusCode, errorBody)
	}

	c.tokenManager.IncrementOperationCount()

	return respBody, nil
}

// get makes a GET request.
func (c *Client) get(ctx context.Context, path string) ([]byte, error) {
	return c.request(ctx, "GET", path, nil)
}

// post makes a POST request.
func (c *Client) post(ctx context.Context, path string, body interface{}) ([]byte, error) {
	return c.request(ctx, "POST", path, body)
}

// delete makes a DELETE request.
func (c *Client) delete(ctx context.Context, path string) ([]byte, error) {
	return c.request(ctx, "DELETE", path, nil)
}

// SetCredentials sets session credentials.
func (c *Client) SetCredentials(sessionID, sessionToken string) {
	c.tokenManager.SetCredentials(sessionID, sessionToken)
}

// ClearCredentials clears session credentials.
func (c *Client) ClearCredentials() {
	c.tokenManager.ClearCredentials()
}

// IsAuthenticated checks if the client is authenticated.
func (c *Client) IsAuthenticated() bool {
	return c.tokenManager.IsAuthenticated()
}

// CircuitState returns the circuit breaker state.
func (c *Client) CircuitState() string {
	return c.circuitBreaker.State()
}

// ResetCircuitBreaker resets the circuit breaker.
func (c *Client) ResetCircuitBreaker() {
	c.circuitBreaker.Reset()
}

// OperationCount returns the operation count.
func (c *Client) OperationCount() int {
	return c.tokenManager.OperationCount()
}

// Health checks server health.
func (c *Client) Health(ctx context.Context) (*HealthResponse, error) {
	data, err := c.get(ctx, "/health")
	if err != nil {
		return nil, err
	}
	var resp HealthResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Ready checks server readiness.
func (c *Client) Ready(ctx context.Context) (*ReadyResponse, error) {
	data, err := c.get(ctx, "/ready")
	if err != nil {
		return nil, err
	}
	var resp ReadyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// GenerateKey generates a new key.
func (c *Client) GenerateKey(ctx context.Context, req GenerateKeyRequest) (*GenerateKeyResponse, error) {
	data, err := c.post(ctx, "/keys", req)
	if err != nil {
		return nil, err
	}
	var resp GenerateKeyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// GetKey gets key metadata.
func (c *Client) GetKey(ctx context.Context, keyID string) (*KeyMetadata, error) {
	data, err := c.get(ctx, "/keys/"+url.PathEscape(keyID))
	if err != nil {
		return nil, err
	}
	var resp KeyMetadata
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ListKeys lists one page of keys, beginning with the oldest.
func (c *Client) ListKeys(ctx context.Context, opts *ListKeysOptions) (*ListKeysResponse, error) {
	path := "/keys"
	if opts != nil {
		params := url.Values{}
		if opts.Namespace != "" {
			params.Set("namespace", opts.Namespace)
		}
		if opts.Limit > 0 {
			params.Set("limit", fmt.Sprintf("%d", opts.Limit))
		}
		if opts.Cursor != "" {
			params.Set("cursor", opts.Cursor)
		}
		if opts.State != "" {
			params.Set("state", string(opts.State))
		}
		if len(params) > 0 {
			path += "?" + params.Encode()
		}
	}

	data, err := c.get(ctx, path)
	if err != nil {
		return nil, err
	}
	var resp ListKeysResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// DeleteKey deletes a key.
func (c *Client) DeleteKey(ctx context.Context, keyID string) error {
	_, err := c.delete(ctx, "/keys/"+url.PathEscape(keyID))
	return err
}

// Sign signs data with a key. Leave hashAlgorithm empty: each kind of key signs with its own hash,
// and the server refuses another one.
func (c *Client) Sign(ctx context.Context, keyID string, data []byte, hashAlgorithm string) (*SignResponse, error) {
	req := map[string]interface{}{
		"data": ToBase64(data),
	}
	if hashAlgorithm != "" {
		req["hash_algorithm"] = hashAlgorithm
	}

	respData, err := c.post(ctx, "/keys/"+url.PathEscape(keyID)+"/sign", req)
	if err != nil {
		return nil, err
	}
	var resp SignResponse
	if err := json.Unmarshal(respData, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Verify verifies a signature.
func (c *Client) Verify(ctx context.Context, keyID string, data []byte, signature string) (*VerifyResponse, error) {
	req := map[string]interface{}{
		"data":      ToBase64(data),
		"signature": signature,
	}

	respData, err := c.post(ctx, "/keys/"+url.PathEscape(keyID)+"/verify", req)
	if err != nil {
		return nil, err
	}
	var resp VerifyResponse
	if err := json.Unmarshal(respData, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Encrypt encrypts data with a key.
//
// The REST API does not implement this: the call returns a
// *ServerError (501).
func (c *Client) Encrypt(ctx context.Context, keyID string, plaintext []byte, aad string) (*EncryptResponse, error) {
	req := map[string]interface{}{
		"plaintext": ToBase64(plaintext),
	}
	if aad != "" {
		req["aad"] = aad
	}

	respData, err := c.post(ctx, "/keys/"+url.PathEscape(keyID)+"/encrypt", req)
	if err != nil {
		return nil, err
	}
	var resp EncryptResponse
	if err := json.Unmarshal(respData, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Decrypt decrypts data with a key.
//
// The REST API does not implement this: the call returns a
// *ServerError (501).
func (c *Client) Decrypt(ctx context.Context, keyID string, ciphertext, nonce, tag, aad string) (*DecryptResponse, error) {
	req := map[string]interface{}{
		"ciphertext": ciphertext,
		"nonce":      nonce,
	}
	if tag != "" {
		req["tag"] = tag
	}
	if aad != "" {
		req["aad"] = aad
	}

	respData, err := c.post(ctx, "/keys/"+url.PathEscape(keyID)+"/decrypt", req)
	if err != nil {
		return nil, err
	}
	var resp DecryptResponse
	if err := json.Unmarshal(respData, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// GetAuditLog gets one page of audit log entries, beginning with the oldest.
func (c *Client) GetAuditLog(ctx context.Context, opts *AuditLogOptions) (*AuditLogResponse, error) {
	path := "/audit"
	if opts != nil {
		params := url.Values{}
		if opts.Namespace != "" {
			params.Set("namespace", opts.Namespace)
		}
		if opts.StartTime != nil {
			params.Set("start", opts.StartTime.Format(time.RFC3339Nano))
		}
		if opts.EndTime != nil {
			params.Set("end", opts.EndTime.Format(time.RFC3339Nano))
		}
		if opts.UserID != "" {
			params.Set("actor", opts.UserID)
		}
		if opts.Operation != "" {
			params.Set("operation", opts.Operation)
		}
		if opts.Limit > 0 {
			params.Set("limit", fmt.Sprintf("%d", opts.Limit))
		}
		if opts.Cursor != "" {
			params.Set("cursor", opts.Cursor)
		}
		if len(params) > 0 {
			path += "?" + params.Encode()
		}
	}

	data, err := c.get(ctx, path)
	if err != nil {
		return nil, err
	}
	var resp AuditLogResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// KeyManager provides high-level key management operations.
//
// The server gives each new key its ID, and keys have no labels. The methods that generate keys
// fail unless keyID is "" and labels is empty.
type KeyManager struct {
	client *Client
}

// GenerateEd25519 generates an Ed25519 signing key.
func (km *KeyManager) GenerateEd25519(ctx context.Context, keyID, namespace string, labels map[string]string) (*GenerateKeyResponse, error) {
	return km.client.GenerateKey(ctx, GenerateKeyRequest{
		KeyID:     keyID,
		Algorithm: KeyAlgorithmEd25519,
		Purpose:   KeyPurposeSign,
		Namespace: namespace,
		Labels:    labels,
	})
}

// GenerateEcdsaP256 generates an ECDSA P-256 key.
func (km *KeyManager) GenerateEcdsaP256(ctx context.Context, keyID, namespace string, labels map[string]string) (*GenerateKeyResponse, error) {
	return km.client.GenerateKey(ctx, GenerateKeyRequest{
		KeyID:     keyID,
		Algorithm: KeyAlgorithmEcdsaP256,
		Purpose:   KeyPurposeSign,
		Namespace: namespace,
		Labels:    labels,
	})
}

// GenerateRSA generates an RSA key.
func (km *KeyManager) GenerateRSA(ctx context.Context, size int, keyID, namespace string, labels map[string]string) (*GenerateKeyResponse, error) {
	var alg KeyAlgorithm
	switch size {
	case 2048:
		alg = KeyAlgorithmRSA2048
	case 3072:
		alg = KeyAlgorithmRSA3072
	case 4096:
		alg = KeyAlgorithmRSA4096
	default:
		return nil, NewValidationError(fmt.Sprintf("invalid RSA size: %d", size), "size")
	}

	return km.client.GenerateKey(ctx, GenerateKeyRequest{
		KeyID:     keyID,
		Algorithm: alg,
		Purpose:   KeyPurposeSign,
		Namespace: namespace,
		Labels:    labels,
	})
}

// GenerateAES generates an AES encryption key.
//
// The REST API does not implement this: the call returns a validation error (400).
func (km *KeyManager) GenerateAES(ctx context.Context, size int, keyID, namespace string, labels map[string]string) (*GenerateKeyResponse, error) {
	var alg KeyAlgorithm
	switch size {
	case 128:
		alg = KeyAlgorithmAES128
	case 256:
		alg = KeyAlgorithmAES256
	default:
		return nil, NewValidationError(fmt.Sprintf("invalid AES size: %d", size), "size")
	}

	return km.client.GenerateKey(ctx, GenerateKeyRequest{
		KeyID:     keyID,
		Algorithm: alg,
		Purpose:   KeyPurposeEncrypt,
		Namespace: namespace,
		Labels:    labels,
	})
}

// Get gets key metadata.
func (km *KeyManager) Get(ctx context.Context, keyID string) (*KeyMetadata, error) {
	return km.client.GetKey(ctx, keyID)
}

// List lists one page of keys, beginning with the oldest.
func (km *KeyManager) List(ctx context.Context, opts *ListKeysOptions) (*ListKeysResponse, error) {
	return km.client.ListKeys(ctx, opts)
}

// Delete deletes a key.
func (km *KeyManager) Delete(ctx context.Context, keyID string) error {
	return km.client.DeleteKey(ctx, keyID)
}

// Exists checks if a key exists.
//
// The answer is only no if the server answers 404. It returns any other error,
// because then nobody knows whether the key exists.
func (km *KeyManager) Exists(ctx context.Context, keyID string) (bool, error) {
	_, err := km.client.GetKey(ctx, keyID)
	var notFound *NotFoundError
	if errors.As(err, &notFound) {
		return false, nil
	}
	return err == nil, err
}
