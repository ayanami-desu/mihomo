package config

import "encoding/json"

type EmberServer struct {
	Enable          bool      `yaml:"enable" json:"enable"`
	Listen          string    `yaml:"listen" json:"listen"`
	JLSConfig       JLSConfig `yaml:"jls-config" json:"jls-config"`
	PaddingScheme   string    `yaml:"padding-scheme,omitempty" json:"padding-scheme,omitempty"`
	MaxTunnels      int       `yaml:"max-tunnels,omitempty" json:"max-tunnels,omitempty"`
	MemoryProfile   string    `yaml:"memory-profile,omitempty" json:"memory-profile,omitempty"`
	MinDetectMs     int       `yaml:"min-detect-ms,omitempty" json:"min-detect-ms,omitempty"`
	MaxWindowKiB    int       `yaml:"max-window-kib,omitempty" json:"max-window-kib,omitempty"`
	DetachedGraceMs int       `yaml:"detached-grace-ms,omitempty" json:"detached-grace-ms,omitempty"`
}

func (e EmberServer) String() string {
	b, _ := json.Marshal(e)
	return string(b)
}
