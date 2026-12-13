package gateway

import (
	"container/heap"
	"context"
	"log/slog"
	"time"
)

const maxScheduledCancelDeadlines = 100_000

type cancelDeadline struct {
	sessionID string
	deadline  time.Time
	delete    bool
	index     int
}

type cancelDeadlineHeap []*cancelDeadline

func (h cancelDeadlineHeap) Len() int           { return len(h) }
func (h cancelDeadlineHeap) Less(i, j int) bool { return h[i].deadline.Before(h[j].deadline) }
func (h cancelDeadlineHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *cancelDeadlineHeap) Push(x any) {
	item := x.(*cancelDeadline)
	item.index = len(*h)
	*h = append(*h, item)
}
func (h *cancelDeadlineHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	item.index = -1
	*h = old[:n-1]
	return item
}

func (h *Handler) enqueueCancelDeadline(sessionID string, deadline time.Time, deleteRecord bool) {
	if sessionID == "" {
		return
	}
	h.cancelScheduleMu.Lock()
	if existing := h.cancelScheduleBySession[sessionID]; existing != nil {
		// A cleanup deadline supersedes a backstop-only deadline. Subsequent
		// cleanup schedules carry the authoritative (possibly later)
		// confirmation+grace deadline. Duplicate backstop schedules retain the
		// earliest deadline: retries must never extend the hard cap measured
		// from the original cancellation.
		if deleteRecord || (!existing.delete && deadline.Before(existing.deadline)) {
			existing.delete = deleteRecord || existing.delete
			existing.deadline = deadline
			heap.Fix(&h.cancelScheduleHeap, existing.index)
		}
		h.cancelScheduleMu.Unlock()
		h.wakeCancelDeadlineWorker()
		return
	}
	if len(h.cancelScheduleBySession) >= maxScheduledCancelDeadlines {
		h.cancelScheduleMu.Unlock()
		slog.Warn("cancel deadline queue full; periodic session reaper will recover", "session", sessionID)
		return
	}
	item := &cancelDeadline{sessionID: sessionID, deadline: deadline, delete: deleteRecord}
	heap.Push(&h.cancelScheduleHeap, item)
	h.cancelScheduleBySession[sessionID] = item
	h.cancelScheduleMu.Unlock()
	h.wakeCancelDeadlineWorker()
}

func (h *Handler) wakeCancelDeadlineWorker() {
	select {
	case h.cancelScheduleWake <- struct{}{}:
	default:
	}
}

func (h *Handler) startCancelDeadlineWorker() {
	h.goAgentWork(func(lifecycleCtx context.Context) {
		timer := time.NewTimer(time.Hour)
		if !timer.Stop() {
			<-timer.C
		}
		defer timer.Stop()
		for {
			h.cancelScheduleMu.Lock()
			var wait time.Duration
			if len(h.cancelScheduleHeap) > 0 {
				wait = time.Until(h.cancelScheduleHeap[0].deadline)
				if wait < 0 {
					wait = 0
				}
			} else {
				wait = time.Hour
			}
			h.cancelScheduleMu.Unlock()
			timer.Reset(wait)
			select {
			case <-lifecycleCtx.Done():
				return
			case <-h.done:
				return
			case <-h.cancelScheduleWake:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				continue
			case <-timer.C:
				for {
					h.cancelScheduleMu.Lock()
					now := time.Now()
					if len(h.cancelScheduleHeap) == 0 || h.cancelScheduleHeap[0].deadline.After(now) {
						h.cancelScheduleMu.Unlock()
						break
					}
					item := heap.Pop(&h.cancelScheduleHeap).(*cancelDeadline)
					delete(h.cancelScheduleBySession, item.sessionID)
					h.cancelScheduleMu.Unlock()
					h.runCancelDeadline(lifecycleCtx, item)
				}
			}
		}
	})
}

func (h *Handler) runCancelDeadline(parent context.Context, item *cancelDeadline) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	state, found, err := h.store.GetSession(ctx, item.sessionID)
	if err != nil {
		if parent.Err() == nil {
			h.enqueueCancelDeadline(item.sessionID, time.Now().Add(5*time.Second), item.delete)
		}
		return
	}
	if !found || state == nil || state.Status != sessionStatusCancelled {
		return
	}
	if !item.delete {
		if !hasCancelConfirmation(state) {
			h.evictSessionSubscribers(item.sessionID)
		}
		return
	}
	if hasCancelConfirmation(state) {
		if deadline, ok := h.cancelEvictionDeadline(state); ok && time.Now().UTC().Before(deadline) {
			h.enqueueCancelDeadline(item.sessionID, deadline, true)
			return
		}
	}
	deleted, err := h.store.DeleteSessionIfUnchanged(ctx, item.sessionID, state.Status, state.Version, state.UpdatedAt)
	if err != nil || !deleted {
		// A concurrent duplicate cancel or confirmation may have changed the
		// snapshot. Coalesce a retry rather than waiting for the idle sweep.
		h.enqueueCancelDeadline(item.sessionID, time.Now().Add(5*time.Second), true)
		return
	}
	h.evictSessionSubscribers(item.sessionID)
	h.forgetSessionFrameRate(item.sessionID)
}
