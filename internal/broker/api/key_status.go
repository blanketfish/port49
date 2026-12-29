package api

import "time"

// KeyStatus is the answer of GET /v1/keys/status: how far the change to a new
// shared key is. It holds device names, key names, version numbers, times and
// the names of the port49d hosts. It never holds a key, a secret_ref, an
// address or a person.
type KeyStatus struct {
	At         time.Time     `json:"at"`
	Keys       []KeyProgress `json:"keys"`
	Devices    []KeyDevice   `json:"devices"`
	TLSDevices int           `json:"tls_devices"`
	Servers    []KeyServer   `json:"port49d_servers"`
	Problems   []string      `json:"problems"` // why no version can go, whatever the devices show; whole sentences
	OneRegion  bool          `json:"one_region"`
	InMemory   bool          `json:"in_memory"`
}

// KeyProgress is one shared key. Its versions' devices, with NotSeen and
// Refused, add up to Devices.
type KeyProgress struct {
	KeyRef   string       `json:"key_ref"`
	Devices  int          `json:"devices"`
	NotSeen  int          `json:"not_seen"`
	Refused  int          `json:"refused"`
	Versions []KeyVersion `json:"versions"` // newest first
}

// KeyVersion is one version of a key and, for an old one, whether it can go.
type KeyVersion struct {
	Version  int        `json:"version"`
	State    string     `json:"state"` // current, next, old
	Devices  int        `json:"devices"`
	LastUsed *time.Time `json:"last_used,omitempty"`
	LastDay  string     `json:"last_day,omitempty"` // the day it stops working, as a date
	Answer   string     `json:"answer,omitempty"`   // keep, not_sure, can_go; old versions only
	Why      []string   `json:"why,omitempty"`      // the sentence, then the reasons of this key
}

// KeyDevice is one device and where it stands.
type KeyDevice struct {
	Device   string     `json:"device"`
	KeyRef   string     `json:"key_ref"`
	Version  int        `json:"version,omitempty"`
	State    string     `json:"state"` // current, next, old, not_seen, refused, not_in_inventory
	LastUsed *time.Time `json:"last_used,omitempty"`
	Server   string     `json:"port49d,omitempty"`
	Reason   string     `json:"reason,omitempty"`
}

// KeyServer is one port49d that reports.
type KeyServer struct {
	Name       string    `json:"name"`
	Started    time.Time `json:"started"`
	LastReport time.Time `json:"last_report"`
	State      string    `json:"state"` // reporting, silent, clock_ahead
}
