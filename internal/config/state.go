package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"cf-tunnel-kit/internal/netutil"
)

// StateStore provides thread-safe, atomic JSON persistence for State.
type StateStore struct {
	path  string
	mu    sync.RWMutex
	state State
}

// NewStateStore loads existing state from path (deep-merged onto DefaultState)
// and clears transient scanning flags on startup.
func NewStateStore(path string) (*StateStore, error) {
	s := &StateStore{
		path:  path,
		state: loadMergedState(path),
	}
	return s, nil
}

func loadMergedState(path string) State {
	def := DefaultState()
	rawBytes, err := os.ReadFile(path)
	if err != nil {
		return def
	}

	var diskMap map[string]any
	if err := json.Unmarshal(rawBytes, &diskMap); err != nil || diskMap == nil {
		return def
	}

	defBytes, err := MarshalJSONNoEscape(def)
	if err != nil {
		return def
	}
	var baseMap map[string]any
	if err := json.Unmarshal(defBytes, &baseMap); err != nil || baseMap == nil {
		return def
	}

	mergedMap := deepMergeMaps(baseMap, diskMap)
	mergedBytes, err := json.Marshal(mergedMap)
	if err != nil {
		return def
	}

	var merged State
	if err := json.Unmarshal(mergedBytes, &merged); err != nil {
		return def
	}

	// Never restore in-progress scanning flags across process restarts.
	merged.Eyeball.Scanning = false
	merged.Tunnel.Scanning = false
	NormalizeState(&merged)
	return merged
}

func deepMergeMaps(base, override map[string]any) map[string]any {
	out := make(map[string]any, len(base))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range override {
		if baseSub, okBase := out[k].(map[string]any); okBase {
			if overSub, okOver := v.(map[string]any); okOver {
				out[k] = deepMergeMaps(baseSub, overSub)
				continue
			}
		}
		out[k] = v
	}
	return out
}

// Snapshot returns a deep copy of the current State.
func (s *StateStore) Snapshot() State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return CloneState(s.state)
}

// Update mutates state under write lock and persists atomically to disk.
func (s *StateStore) Update(fn func(*State)) (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	next := CloneState(s.state)
	fn(&next)
	NormalizeState(&next)

	if err := s.saveLocked(next); err != nil {
		return CloneState(s.state), err
	}
	s.state = next
	return CloneState(s.state), nil
}

// AddHistory prepends an audit entry (max 100 entries) and persists atomically.
func (s *StateStore) AddHistory(category, action, detail string, ok bool, actor string) error {
	actorClean := strings.TrimSpace(actor)
	formattedDetail := detail
	if actorClean != "" && !strings.HasPrefix(detail, fmt.Sprintf("[%s]", actorClean)) {
		formattedDetail = fmt.Sprintf("[%s] %s", actorClean, detail)
	}
	now := time.Now()
	entry := HistoryEntry{
		TS:       now.Unix(),
		Time:     now.Format("2006-01-02 15:04:05"),
		Category: category,
		Action:   action,
		Detail:   formattedDetail,
		OK:       ok,
		Actor:    actorClean,
	}

	_, err := s.Update(func(st *State) {
		hist := make([]HistoryEntry, 0, len(st.History)+1)
		hist = append(hist, entry)
		hist = append(hist, st.History...)
		if len(hist) > 100 {
			hist = hist[:100]
		}
		st.History = hist
	})
	return err
}

func (s *StateStore) saveLocked(st State) error {
	data, err := MarshalJSONIndentNoEscape(st)
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	return netutil.AtomicWriteFile(s.path, data, 0o600)
}
