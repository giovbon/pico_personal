package main

import "testing"

func TestAPIListenAddressRequiresLoopbackByDefault(t *testing.T) {
	tests := []struct {
		name string
		address string
		allowRemote bool
		wantErr bool
	}{
		{name:"IPv4 loopback", address:"127.0.0.1:8787"},
		{name:"IPv6 loopback", address:"[::1]:8787"},
		{name:"wildcard requires explicit opt-in", address:"0.0.0.0:8787", wantErr:true},
		{name:"remote accepted only with opt-in", address:"0.0.0.0:8787", allowRemote:true},
		{name:"hostname rejected", address:"localhost:8787", wantErr:true},
		{name:"invalid address rejected", address:"not-an-address", wantErr:true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateAPIListenAddress(test.address, test.allowRemote)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateAPIListenAddress(%q, %v) error = %v, wantErr %v",
					test.address, test.allowRemote, err, test.wantErr)
			}
		})
	}
}
