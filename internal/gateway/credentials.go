package gateway

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

type Claims struct {
	TokenID  string    `json:"token_id"`
	TaskID   string    `json:"task_id"`
	TenantID string    `json:"tenant_id"`
	AgentID  string    `json:"agent_id"`
	UserID   string    `json:"user_id"`
	Tool     string    `json:"tool"`
	Resource string    `json:"resource"`
	Nonce    string    `json:"nonce"`
	Expires  time.Time `json:"expires"`
}

type CredentialManager struct {
	secret []byte
	mu     sync.Mutex
	used   map[string]time.Time
	now    func() time.Time
}

func NewCredentialManager(secret []byte) (*CredentialManager, error) {
	if len(secret) < 32 {
		return nil, fmt.Errorf("gateway signing key must contain at least 32 bytes")
	}
	return &CredentialManager{secret: append([]byte(nil), secret...), used: make(map[string]time.Time), now: time.Now}, nil
}

func RandomKey() ([]byte, error) {
	key := make([]byte, 32)
	_, err := rand.Read(key)
	return key, err
}

func (m *CredentialManager) sign(claims Claims) string {
	canonical, _ := json.Marshal(claims)
	digest := hmac.New(sha256.New, m.secret)
	digest.Write(canonical)
	return base64.RawURLEncoding.EncodeToString(digest.Sum(nil))
}

func (m *CredentialManager) Issue(claims Claims) (string, error) {
	if claims.TaskID == "" || claims.TenantID == "" || claims.AgentID == "" || claims.UserID == "" || claims.Tool == "" || claims.Resource == "" || claims.Nonce == "" {
		return "", fmt.Errorf("%w: incomplete credential claims", ErrInvalidToken)
	}
	if !claims.Expires.After(m.now()) {
		return "", fmt.Errorf("%w: expiry must be in the future", ErrInvalidToken)
	}
	if claims.Expires.Sub(m.now()) > time.Hour {
		return "", fmt.Errorf("%w: credentials are limited to one hour", ErrInvalidToken)
	}
	claims.TokenID = fmt.Sprintf("%x", sha256.Sum256([]byte(claims.Nonce)))[:16]
	encoded, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(encoded) + "." + m.sign(claims), nil
}

func (m *CredentialManager) VerifyAndConsume(token string, action Action) (Claims, error) {
	var claims Claims
	encoded, signature, ok := splitToken(token)
	if !ok {
		return claims, ErrInvalidToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return claims, ErrInvalidToken
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return claims, ErrInvalidToken
	}
	if !hmac.Equal([]byte(signature), []byte(m.sign(claims))) {
		return claims, ErrInvalidToken
	}
	if !claims.Expires.After(m.now()) {
		return claims, ErrInvalidToken
	}
	if claims.TaskID != action.TaskID || claims.TenantID != action.TenantID || claims.AgentID != action.AgentID || claims.UserID != action.UserID || claims.Tool != action.Tool || claims.Resource != action.Resource {
		return claims, ErrInvalidToken
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for nonce, expiry := range m.used {
		if !expiry.After(m.now()) {
			delete(m.used, nonce)
		}
	}
	if _, exists := m.used[claims.Nonce]; exists {
		return claims, ErrInvalidToken
	}
	m.used[claims.Nonce] = claims.Expires
	return claims, nil
}

func splitToken(token string) (string, string, bool) {
	for i := len(token) - 1; i >= 0; i-- {
		if token[i] == '.' {
			return token[:i], token[i+1:], i > 0 && i+1 < len(token)
		}
	}
	return "", "", false
}
