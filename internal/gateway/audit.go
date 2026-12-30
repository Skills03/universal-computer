package gateway

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const genesisHash = "GENESIS"

type AuditLog struct {
	mu       sync.Mutex
	root     string
	file     *os.File
	sequence int64
	previous string
}

func NewAuditLog(root string) (*AuditLog, error) {
	if err := os.MkdirAll(filepath.Join(root, "payloads"), 0o700); err != nil {
		return nil, err
	}
	log := &AuditLog{root: root, previous: genesisHash}
	path := filepath.Join(root, "events.jsonl")
	if err := log.load(path); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return nil, err
	}
	log.file = file
	return log, nil
}

func (l *AuditLog) load(path string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	previous := genesisHash
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var event Event
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			return fmt.Errorf("audit log is corrupt: %w", err)
		}
		if event.PreviousHash != previous || event.Hash != hashEvent(event) {
			return fmt.Errorf("audit log hash chain validation failed at sequence %d", event.Sequence)
		}
		l.sequence = event.Sequence
		previous = event.Hash
	}
	l.previous = previous
	return nil
}

func (l *AuditLog) Append(action Action, effect Effect, output json.RawMessage, actionErr error, latency time.Duration, links ...ReplayLink) (Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return Event{}, fmt.Errorf("audit log is closed")
	}
	action.Credential = ""
	action.Input = redactRawMessage(action.Input)
	input := redactJSON(action)
	redactedOutput := redactJSON(output)
	inputHash, err := l.storePayload(input)
	if err != nil {
		return Event{}, err
	}
	outputHash := ""
	if output != nil {
		outputHash, err = l.storePayload(redactedOutput)
		if err != nil {
			return Event{}, err
		}
	}
	errorText := ""
	if actionErr != nil {
		errorText = actionErr.Error()
	}
	l.sequence++
	if len(links) > 1 {
		return Event{}, fmt.Errorf("only one replay link is allowed")
	}
	event := Event{
		Sequence: l.sequence, Time: time.Now().UTC(), TaskID: action.TaskID,
		TenantID: action.TenantID, AgentID: action.AgentID, UserID: action.UserID,
		Tool: action.Tool, Resource: action.Resource, Effect: effect,
		InputHash: inputHash, OutputHash: outputHash, LatencyMS: latency.Milliseconds(),
		TokensIn: action.TokensIn, TokensOut: action.TokensOut, CostUSD: action.CostUSD,
		Model: action.Model, ContextVersion: action.ContextVersion,
		Error: errorText, PreviousHash: l.previous,
	}
	if len(links) == 1 {
		event.ReplayOf = links[0].ReplayOf
		event.BranchID = links[0].BranchID
	}
	event.Hash = hashEvent(event)
	encoded, err := json.Marshal(event)
	if err != nil {
		return Event{}, err
	}
	if _, err := l.file.Write(append(encoded, '\n')); err != nil {
		return Event{}, err
	}
	if err := l.file.Sync(); err != nil {
		return Event{}, err
	}
	l.previous = event.Hash
	return event, nil
}

func (l *AuditLog) storePayload(payload any) (string, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(encoded))
	path := filepath.Join(l.root, "payloads", digest+".json")
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		return "", err
	}
	return digest, nil
}

func (l *AuditLog) Payload(hash string) ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !validHash(hash) {
		return nil, fmt.Errorf("invalid payload hash")
	}
	return os.ReadFile(filepath.Join(l.root, "payloads", hash+".json"))
}

func validHash(hash string) bool {
	if len(hash) != 64 {
		return false
	}
	for _, char := range hash {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}

func (l *AuditLog) Events(taskID string) ([]Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	data, err := os.ReadFile(filepath.Join(l.root, "events.jsonl"))
	if err != nil {
		return nil, err
	}
	var events []Event
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var event Event
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			return nil, err
		}
		if taskID == "" || event.TaskID == taskID {
			events = append(events, event)
		}
	}
	sort.Slice(events, func(i, j int) bool { return events[i].Sequence < events[j].Sequence })
	return events, nil
}

func (l *AuditLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

func hashEvent(event Event) string {
	event.Hash = ""
	encoded, _ := json.Marshal(event)
	digest := sha256.Sum256([]byte(event.PreviousHash + string(encoded)))
	return fmt.Sprintf("%x", digest)
}

func redactJSON(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		result := make(map[string]any, len(typed))
		for key, item := range typed {
			if sensitiveKey(key) {
				result[key] = "[REDACTED]"
			} else {
				result[key] = redactJSON(item)
			}
		}
		return result
	case []any:
		result := make([]any, len(typed))
		for index, item := range typed {
			result[index] = redactJSON(item)
		}
		return result
	case json.RawMessage:
		var decoded any
		if err := json.Unmarshal(typed, &decoded); err != nil {
			return "[REDACTED_INVALID_JSON]"
		}
		return redactJSON(decoded)
	default:
		return value
	}
}

func redactRawMessage(raw json.RawMessage) json.RawMessage {
	if raw == nil {
		return nil
	}
	encoded, _ := json.Marshal(redactJSON(raw))
	return encoded
}

func sensitiveKey(key string) bool {
	key = strings.ToLower(key)
	for _, marker := range []string{"credential", "authorization", "api_key", "apikey", "password", "secret", "cookie", "private_key", "token"} {
		if strings.Contains(key, marker) {
			return true
		}
	}
	return false
}
