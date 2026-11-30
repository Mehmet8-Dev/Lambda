package transport

import "testing"

func TestParseStaticMap(t *testing.T) {
	m, err := ParseStaticMap("master.internal=10.0.0.8, backup=192.168.1.5")
	if err != nil || m["master.internal"] != "10.0.0.8" || m["backup"] != "192.168.1.5" {
		t.Fatalf("map=%v err=%v", m, err)
	}
	if _, err := ParseStaticMap("master=not-an-ip"); err == nil {
		t.Fatal("expected invalid IP error")
	}
}
