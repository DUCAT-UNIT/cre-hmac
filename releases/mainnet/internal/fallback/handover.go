package fallback

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const FallbackSource = "ducat-server-fallback-v1"

// Handover is per-network persistent state, protected by the worker's process
// lock. Quote times are evidence times; LastCheck is only a clock rollback guard.
type Handover struct {
	Version   int    `json:"version"`
	Network   string `json:"network"`
	Mode      string `json:"mode"`
	StartedAt int64  `json:"started_at"`
	LastCheck int64  `json:"last_check"`
	LastCRE   int64  `json:"last_cre"`
	Streak    int    `json:"streak"`
}

func NewHandover(network string, now time.Time) *Handover {
	return &Handover{Version: 1, Network: network, Mode: "standby", StartedAt: now.Unix()}
}

func (s *Handover) Validate(network string, now time.Time) error {
	if s.Version != 1 || s.Network != network || (s.Mode != "standby" && s.Mode != "active") ||
		s.StartedAt <= 0 || s.StartedAt > now.Unix() || s.LastCheck > now.Unix() ||
		s.LastCheck < 0 || s.LastCRE < 0 || s.LastCRE > now.Unix() ||
		(s.LastCRE != 0 && s.LastCRE <= s.StartedAt) ||
		s.Streak < 0 || s.Streak > 4 || (s.Streak > 0 && s.LastCRE == 0) {
		return fmt.Errorf("invalid handover state or clock moved backwards")
	}
	return nil
}

// Observe accepts only fully verified fresh quotes. Existing CRE snapshots have
// no source tag; server snapshots are tagged before signing. The startup cutoff
// excludes untagged quotes from the previous server release. This identifies the
// two configured writers, not independent proof of enclave execution.
func (s *Handover) Observe(q *Snapshot, now time.Time) error {
	if err := s.Validate(s.Network, now); err != nil {
		return err
	}
	s.LastCheck = now.Unix()
	isCRE := q != nil && q.Source == "" && q.BaseStamp > s.StartedAt &&
		q.BaseStamp >= PreviousMinuteStart(now) && q.BaseStamp <= now.Unix()
	if isCRE && q.BaseStamp > s.LastCRE {
		minute := q.BaseStamp / 60
		if s.Streak > 0 && minute == s.LastCRE/60+1 {
			s.Streak++
		} else if minute != s.LastCRE/60 || s.Streak == 0 {
			s.Streak = 1
		}
		if s.Streak > 4 {
			s.Streak = 4
		}
		s.LastCRE = q.BaseStamp
	} else if !isCRE && s.LastCRE/60 < PreviousMinuteStart(now)/60 {
		s.Streak = 0
	}
	if s.Mode == "active" && s.Streak >= 4 {
		s.Mode = "standby"
	}
	anchor := s.LastCRE
	if anchor == 0 {
		anchor = s.StartedAt
	}
	if s.Mode == "standby" && now.Unix()-anchor >= 300 {
		s.Mode = "active"
		s.Streak = 0
	}
	return nil
}

func LoadHandover(path, network string, now time.Time) (*Handover, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return NewHandover(network, now), nil
	}
	if err != nil {
		return nil, err
	}
	var s Handover
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("invalid handover state JSON")
	}
	if err := s.Validate(network, now); err != nil {
		return nil, err
	}
	return &s, nil
}

// SaveHandover atomically persists public coordination metadata before signing.
// A corrupt or unwritable file is an error, never permission to take over.
func SaveHandover(path string, s *Handover) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".handover-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(append(raw, '\n')); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
