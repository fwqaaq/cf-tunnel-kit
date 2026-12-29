package routes

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// OpResult is the standardized outcome payload of an asynchronous operation.
type OpResult struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	Value any    `json:"value,omitempty"`
}

// Operation represents a tracked asynchronous job returned by /api/ops/<op_id>.
type Operation struct {
	OpID      string    `json:"op_id"`
	Action    string    `json:"action"`
	Actor     string    `json:"actor"`
	Status    string    `json:"status"` // "running", "done", "failed"
	CreatedAt float64   `json:"created_at"`
	UpdatedAt float64   `json:"updated_at"`
	Result    *OpResult `json:"result"`
	Error     string    `json:"error"`
}

// OperationTracker tracks asynchronous mutating operations with bounded retention and TTL pruning.
type OperationTracker struct {
	mu      sync.Mutex
	maxSize int
	ttlSec  float64
	ops     map[string]*Operation
}

// NewOperationTracker creates an OperationTracker (defaults: maxSize=50, ttl=600s).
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
		ops:     make(map[string]*Operation),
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
					oldestID = opID
					oldestTS = op.CreatedAt
					foundFinished = true
				}
			}
		}
		if !foundFinished {
			for opID, op := range t.ops {
				if oldestID == "" || op.CreatedAt < oldestTS {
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

// Submit registers and launches an asynchronous operation in the background, returning its initial snapshot.
func (t *OperationTracker) Submit(action string, fn func() OpResult, delay time.Duration, actor string) Operation {
	nowTS := nowFloatSec()
	opID := fmt.Sprintf("op_%d_%s", int64(nowTS), randomHex4())

	op := &Operation{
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
	initial := cloneOp(op)
	t.mu.Unlock()

	go func() {
		if delay > 0 {
			time.Sleep(delay)
		}
		var res OpResult
		func() {
			defer func() {
				if r := recover(); r != nil {
					res = OpResult{OK: false, Error: fmt.Sprintf("panic: %v", r)}
				}
			}()
			res = fn()
		}()

		doneTS := nowFloatSec()
		t.mu.Lock()
		defer t.mu.Unlock()
		cur, ok := t.ops[opID]
		if !ok {
			return
		}
		cur.Result = &res
		cur.UpdatedAt = doneTS
		if res.OK {
			cur.Status = "done"
			cur.Error = ""
		} else {
			cur.Status = "failed"
			if res.Error != "" {
				cur.Error = res.Error
			} else {
				cur.Error = "operation failed"
			}
		}
		t.pruneLocked(doneTS)
	}()

	return initial
}

// Get returns a snapshot copy of the operation if found.
func (t *OperationTracker) Get(opID string) (Operation, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(nowFloatSec())
	op, ok := t.ops[opID]
	if !ok {
		return Operation{}, false
	}
	return cloneOp(op), true
}

func cloneOp(op *Operation) Operation {
	cp := *op
	if op.Result != nil {
		r := *op.Result
		cp.Result = &r
	}
	return cp
}
