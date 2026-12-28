package runtime

import (
	"time"
)

// MonotonicDeadline tracks an immutable monotonic timeout budget.
type MonotonicDeadline struct {
	deadline time.Time
}

func NewMonotonicDeadline(timeoutMs int) *MonotonicDeadline {
	if timeoutMs < 0 {
		timeoutMs = 0
	}
	return &MonotonicDeadline{
		deadline: time.Now().Add(time.Duration(timeoutMs) * time.Millisecond),
	}
}

func (d *MonotonicDeadline) RemainingMs() int {
	if d == nil {
		return 800
	}
	rem := time.Until(d.deadline)
	if rem <= 0 {
		return 0
	}
	return int(rem / time.Millisecond)
}

func (d *MonotonicDeadline) Remaining() time.Duration {
	if d == nil {
		return 800 * time.Millisecond
	}
	rem := time.Until(d.deadline)
	if rem < 0 {
		return 0
	}
	return rem
}

func (d *MonotonicDeadline) IsExpired() bool {
	if d == nil {
		return false
	}
	return time.Until(d.deadline) <= 0
}

func (d *MonotonicDeadline) Time() time.Time {
	if d == nil {
		return time.Now().Add(800 * time.Millisecond)
	}
	return d.deadline
}
