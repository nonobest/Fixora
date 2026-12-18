package mcp

import (
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/fix"
)

func reviewedRepairDigest(patch string, check *fix.ConnectionCheck) [32]byte {
	if check == nil {
		return sha256.Sum256([]byte(patch))
	}
	contract, _ := json.Marshal(check)
	return sha256.Sum256(append(append([]byte(patch), 0), contract...))
}

func sameConnectionCheck(a, b *fix.ConnectionCheck) bool { return reflect.DeepEqual(a, b) }

const repairPlanTTL = 15 * time.Minute

type repairPlanRecord struct {
	Resource, Namespace, UID, ResourceVersion, PatchSHA256 string
	Finding                                                analyzer.Finding
	Plan                                                   fix.Plan
	Expires                                                time.Time
}

type repairPlanRegistry struct {
	mu    sync.Mutex
	items map[string]repairPlanRecord
}

func newRepairPlanRegistry() *repairPlanRegistry {
	return &repairPlanRegistry{items: make(map[string]repairPlanRecord)}
}

func repairPlanKey(resource, namespace, uid, resourceVersion, patchSHA256 string) string {
	return strings.ToLower(strings.TrimSpace(resource)) + "\x00" + namespace + "\x00" + uid + "\x00" + resourceVersion + "\x00" + strings.ToLower(patchSHA256)
}

func (r *repairPlanRegistry) add(record repairPlanRecord) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	for key, item := range r.items {
		if now.After(item.Expires) {
			delete(r.items, key)
		}
	}
	record.Expires = now.Add(repairPlanTTL)
	r.items[repairPlanKey(record.Resource, record.Namespace, record.UID, record.ResourceVersion, record.PatchSHA256)] = record
}

func (r *repairPlanRegistry) get(resource, namespace, uid, resourceVersion, patchSHA256 string) (repairPlanRecord, bool) {
	if r == nil {
		return repairPlanRecord{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	key := repairPlanKey(resource, namespace, uid, resourceVersion, patchSHA256)
	item, ok := r.items[key]
	if !ok {
		return repairPlanRecord{}, false
	}
	if time.Now().After(item.Expires) {
		delete(r.items, key)
		return repairPlanRecord{}, false
	}
	return item, true
}
