package models

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// MacSchedule restricts when a MAC is allowed online.
// Days are ISO weekday numbers: 1=Mon .. 7=Sun.
// StartMin and EndMin are minutes from midnight (0..1439); EndMin < StartMin
// wraps across midnight (e.g. 22:00-06:00).
// An empty Days slice or StartMin == EndMin means unrestricted within expires_at.
type MacSchedule struct {
	Days     []int `json:"days"`
	StartMin int   `json:"start_min"`
	EndMin   int   `json:"end_min"`
}

var weekdayNames = [...]string{"", "一", "二", "三", "四", "五", "六", "日"}

// Active reports whether the MAC is permitted online at time t.
func (s MacSchedule) Active(t time.Time) bool {
	if s.IsEmpty() {
		return true
	}
	wd := int(t.Weekday())
	if wd == 0 {
		wd = 7 // ISO Sunday = 7
	}
	dayOK := false
	for _, d := range s.Days {
		if d == wd {
			dayOK = true
			break
		}
	}
	if !dayOK {
		return false
	}
	nowMin := t.Hour()*60 + t.Minute()
	if s.StartMin < s.EndMin {
		return nowMin >= s.StartMin && nowMin < s.EndMin
	}
	return nowMin >= s.StartMin || nowMin < s.EndMin
}

// IsEmpty reports whether the schedule imposes no time restriction.
func (s MacSchedule) IsEmpty() bool {
	return len(s.Days) == 0 || s.StartMin == s.EndMin
}

// String formats the schedule in Chinese (e.g. "周一二三四五 18:00-22:00"), or "" if empty.
func (s MacSchedule) String() string {
	if s.IsEmpty() {
		return ""
	}
	var b strings.Builder
	b.Grow(32)
	b.WriteString("周")
	for _, d := range s.Days {
		if d >= 1 && d <= 7 {
			b.WriteString(weekdayNames[d])
		}
	}
	fmt.Fprintf(&b, " %02d:%02d-%02d:%02d",
		s.StartMin/60, s.StartMin%60,
		s.EndMin/60, s.EndMin%60)
	return b.String()
}

// ParseSchedule decodes macs.schedule_json; blank input returns a zero MacSchedule.
func ParseSchedule(j string) (MacSchedule, error) {
	if strings.TrimSpace(j) == "" {
		return MacSchedule{}, nil
	}
	var s MacSchedule
	if err := json.Unmarshal([]byte(j), &s); err != nil {
		return s, err
	}
	if s.StartMin < 0 || s.StartMin > 1439 || s.EndMin < 0 || s.EndMin > 1439 {
		return s, fmt.Errorf("schedule minutes out of range")
	}
	for _, d := range s.Days {
		if d < 1 || d > 7 {
			return s, fmt.Errorf("invalid weekday: %d", d)
		}
	}
	return s, nil
}

// JSON encodes the schedule for storage, returning "" when empty.
func (s MacSchedule) JSON() string {
	if s.IsEmpty() {
		return ""
	}
	b, _ := json.Marshal(s)
	return string(b)
}
