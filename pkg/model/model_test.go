package model

import (
	"encoding/json"
	"testing"
)

func TestFlexibleJSONTypes(t *testing.T) {
	var m1, m2 VulnMatch
	if err := json.Unmarshal([]byte(`{"vulnId":"CVE-1","cwe":"CWE-89"}`), &m1); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"vulnId":"CVE-2","cwe":["CWE-79","CWE-89"]}`), &m2); err != nil {
		t.Fatal(err)
	}
	if m1.CWE.First() != "CWE-89" || len(m2.CWE) != 2 {
		t.Fatalf("unexpected FlexStringSlice: %+v / %+v", m1.CWE, m2.CWE)
	}

	var r1, r2 HTTPSpec
	if err := json.Unmarshal([]byte(`{"auth":true}`), &r1); err != nil || !r1.Auth.Required {
		t.Fatalf("expected bool auth=true, got %+v (%v)", r1.Auth, err)
	}
	if err := json.Unmarshal([]byte(`{"auth":["API Key"]}`), &r2); err != nil || !r2.Auth.Required || len(r2.Auth.Methods) != 1 {
		t.Fatalf("expected array auth, got %+v (%v)", r2.Auth, err)
	}

	var fr FrameSpec
	if err := json.Unmarshal([]byte(`{"sync":[{"value":"0xAA55"}],"lengths":[{"name":"len"}],"checksum":{"algo":"crc16"}}`), &fr); err != nil {
		t.Fatal(err)
	}
	if len(fr.Sync) != 1 || fr.Sync[0] != "0xAA55" || len(fr.Checksum) != 1 || fr.Checksum[0] != "crc16" {
		t.Fatalf("unexpected FrameSpec: %+v", fr)
	}
}
