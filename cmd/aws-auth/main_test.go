package main

import (
	"runtime/debug"
	"testing"
)

func buildInfo(moduleVersion string, ok bool) func() (*debug.BuildInfo, bool) {
	return func() (*debug.BuildInfo, bool) {
		if !ok {
			return nil, false
		}
		return &debug.BuildInfo{Main: debug.Module{Version: moduleVersion}}, true
	}
}

func TestResolveVersion(t *testing.T) {
	tests := []struct {
		name     string
		injected string
		info     func() (*debug.BuildInfo, bool)
		want     string
	}{
		{"injected version wins", "v1.2.3", buildInfo("v9.9.9", true), "v1.2.3"},
		{"module version from go install", "dev", buildInfo("v1.0.1", true), "v1.0.1"},
		{"local build without module version", "dev", buildInfo("(devel)", true), "dev"},
		{"empty module version", "dev", buildInfo("", true), "dev"},
		{"no build info", "dev", buildInfo("", false), "dev"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := resolveVersion(tt.injected, tt.info); got != tt.want {
				t.Errorf("resolveVersion() = %q, want %q", got, tt.want)
			}
		})
	}
}
