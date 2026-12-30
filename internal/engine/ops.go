package engine

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"

	"cf-tunnel-kit/internal/config"
)

// Operation represents a tracked async mutating operation polled via /api/ops/<op_id>.
type Operation struct {
	OpID      string         `json:"op_id"`
	Action    string         `json:"action"`
	Actor     string         `json:"actor"`
	Status    string         `json:"status"`
	CreatedAt float64        `json:"created_at"`
	UpdatedAt float64        `json:"updated_at"`
	Result    map[string]any `json:"result"`
	Error     string         `json:"error"`
}

// OperationTracker tracks async operations with bounded retention and TTL pruning.
type OperationTracker struct {
	mu      sync.Mutex
	maxSize int
	ttlSec  float64
	ops     map[string]Operation
}

// NewOperationTracker creates a new OperationTracker (defaults: maxSize=50, ttl=600s).
func NewOperationTracker(maxSize int, ttl time.Duration) *OperationTracker {
	if maxSize <= 0 {
		maxSize = 50
	}
	if ttl <= 0 {
		ttl = 600 * time.Second
	}
	return &OperationTracker{
		maxSize: maxSize,
		ttlSec:  ttl.Seconds(),
		ops:     make(map[string]Operation),
	}
}

func nowFloatSec() float64 {
	return float64(time.Now().UnixNano()) / 1e9
}

func randomHex4() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "00000000"
	}
	return hex.EncodeToString(b[:])
}

func cloneOperation(op Operation) Operation {
	cp := op
	if op.Result != nil {
		raw, err := config.MarshalJSONNoEscape(op.Result)
		if err == nil {
			var resCopy map[string]any
			if json.Unmarshal(raw, &resCopy) == nil {
				cp.Result = resCopy
			}
		}
	}
	return cp
}

func toResultMap(v any) map[string]any {
	if v == nil {
		return map[string]any{"ok": false, "value": nil}
	}
	if m, ok := v.(map[string]any); ok {
		return m
	}
	raw, err := config.MarshalJSONNoEscape(v)
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return map[string]any{"ok": true, "value": v}
	}
	return out
}

func (t *OperationTracker) pruneLocked(nowTS float64) {
	for opID, op := range t.ops {
		if op.Status != "running" && (nowTS-op.UpdatedAt) > t.ttlSec {
			delete(t.ops, opID)
		}
	}
	for len(t.ops) > t.maxSize {
		var oldestID string
		var oldestTS float64
		foundFinished := false
		for opID, op := range t.ops {
			if op.Status != "running" {
				if !foundFinished || op.CreatedAt < oldestTS {
					foundFinished = true
					oldestID = opID
					oldestTS = op.CreatedAt
				}
			}
		}
		if !foundFinished {
			first := true
			for opID, op := range t.ops {
				if first || op.CreatedAt < oldestTS {
					first = false
					oldestID = opID
					oldestTS = op.CreatedAt
				}
			}
		}
		if oldestID == "" {
			break
		}
		delete(t.ops, oldestID)
	}
}

// Submit registers and executes fn asynchronously, returning the initial Operation snapshot.
func (t *OperationTracker) Submit(action string, fn func() any, delay time.Duration, actor string) Operation {
	nowTS := nowFloatSec()
	opID := fmt.Sprintf("op_%d_%s", int64(nowTS), randomHex4())
	op := Operation{
		OpID:      opID,
		Action:    action,
		Actor:     actor,
		Status:    "running",
		CreatedAt: nowTS,
		UpdatedAt: nowTS,
		Result:    nil,
		Error:     "",
	}

	t.mu.Lock()
	t.ops[opID] = op
	t.pruneLocked(nowTS)
	initial := cloneOperation(op)
	t.mu.Unlock()

	go func() {
		if delay > 0 {
			time.Sleep(delay)
		}
		var resMap map[string]any
		var status, errMsg string
		func() {
			defer func() {
				if r := recover(); r != nil {
					resMap = map[string]any{"ok": false, "error": fmt.Sprintf("panic: %v", r)}
					status = "failed"
					errMsg = fmt.Sprintf("panic: %v", r)
				}
			}()
			rawRes := fn()
			resMap = toResultMap(rawRes)
			okVal, _ := resMap["ok"].(bool)
			if okVal {
				status = "done"
				errMsg = ""
			} else {
				status = "failed"
				if es, ok := resMap["error"].(string); ok && es != "" {
					errMsg = es
				} else if resMap["error"] != nil {
					errMsg = fmt.Sprintf("%v", resMap["error"])
				} else {
					errMsg = "operation failed"
				}
			}
		}()

		doneTS := nowFloatSec()
		t.mu.Lock()
		if cur, exists := t.ops[opID]; exists {
			cur.Status = status
			cur.UpdatedAt = doneTS
			cur.Result = toResultMap(resMap)
			cur.Error = errMsg
			t.ops[opID] = cur
		}
		t.pruneLocked(doneTS)
		t.mu.Unlock()
	}()

	return initial
}

// GetOp returns a deep copy of the tracked operation if present.
func (t *OperationTracker) GetOp(opID string) (Operation, bool) {
	nowTS := nowFloatSec()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(nowTS)
	op, ok := t.ops[opID]
	if !ok {
		return Operation{}, false
	}
	return cloneOperation(op), true
}

// ListOps returns all active/retained operations sorted by CreatedAt descending.
func (t *OperationTracker) ListOps() []Operation {
	nowTS := nowFloatSec()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(nowTS)
	out := make([]Operation, 0, len(t.ops))
	for _, op := range t.ops {
		out = append(out, cloneOperation(op))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out
}
