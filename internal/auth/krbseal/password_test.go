package krbseal

import "testing"

func TestBuildKrb5ConfigDNS(t *testing.T) {
	c, err := buildKrb5Config("corp.local", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if c.LibDefaults.DefaultRealm != "CORP.LOCAL" {
		t.Errorf("DefaultRealm = %q, want CORP.LOCAL", c.LibDefaults.DefaultRealm)
	}
	if !c.LibDefaults.DNSLookupKDC {
		t.Error("DNSLookupKDC should be true when no KDC is given")
	}
	if c.LibDefaults.UDPPreferenceLimit != 1 {
		t.Errorf("UDPPreferenceLimit = %d, want 1", c.LibDefaults.UDPPreferenceLimit)
	}
}

func TestBuildKrb5ConfigExplicitKDC(t *testing.T) {
	c, err := buildKrb5Config("corp.local", "kdc.corp.local:88")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if c.LibDefaults.DefaultRealm != "CORP.LOCAL" {
		t.Errorf("DefaultRealm = %q, want CORP.LOCAL", c.LibDefaults.DefaultRealm)
	}
	if c.LibDefaults.DNSLookupKDC {
		t.Error("DNSLookupKDC should be false when an explicit KDC is given")
	}
	var found bool
	for _, r := range c.Realms {
		if r.Realm == "CORP.LOCAL" {
			for _, k := range r.KDC {
				if k == "kdc.corp.local:88" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Error("explicit KDC not found in config realms")
	}
}
