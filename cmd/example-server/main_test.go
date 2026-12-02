package main

import "testing"

func TestLoopbackAddr(t *testing.T) {
	for flagValue, want := range map[string]string{
		":8080":           "127.0.0.1:8080",
		"127.0.0.1:8080":  "127.0.0.1:8080",
		"localhost:8080":  "localhost:8080",
		"[::1]:8080":      "[::1]:8080",
		"127.10.0.1:9000": "127.10.0.1:9000",
	} {
		got, err := loopbackAddr(flagValue)
		if err != nil || got != want {
			t.Errorf("loopbackAddr(%q) = (%q, %v), want (%q, nil)", flagValue, got, err, want)
		}
	}
}

func TestLoopbackAddrRefusesNonLoopback(t *testing.T) {
	for _, flagValue := range []string{"0.0.0.0:8080", "[::]:8080", "192.168.1.10:8080", "example.com:8080", "8080"} {
		if got, err := loopbackAddr(flagValue); err == nil {
			t.Errorf("loopbackAddr(%q) = %q, want an error", flagValue, got)
		}
	}
}
