package routing

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func encodeMMDBString(s string) []byte {
	b := []byte(s)
	out := []byte{0x40 | byte(len(b))}
	return append(out, b...)
}

func encodeMMDBUint16(v uint16) []byte {
	if v == 0 {
		return []byte{0x00 | 0x05<<5} // uint16 len 0
	}
	return []byte{(0x05 << 5) | 2, byte(v >> 8), byte(v)}
}

// buildMinimalTestMMDB constructs a valid v2.0 MaxMind DB mapping 128.0.0.0/1 to countryISO/continentCode.
func buildMinimalTestMMDB(countryISO, continentCode string) []byte {
	var buf bytes.Buffer
	// 1 node, 24-bit records (6 bytes): left=0 (empty), right=17 (node_count(1)+16+0)
	buf.Write([]byte{0, 0, 0, 0, 0, 17})
	// 16-byte null separator
	buf.Write(make([]byte, 16))
	// Data section: map(2) { "country": map(1){"iso_code": countryISO}, "continent": map(1){"code": continentCode} }
	buf.WriteByte(0xe2)
	buf.Write(encodeMMDBString("country"))
	buf.WriteByte(0xe1)
	buf.Write(encodeMMDBString("iso_code"))
	buf.Write(encodeMMDBString(countryISO))
	buf.Write(encodeMMDBString("continent"))
	buf.WriteByte(0xe1)
	buf.Write(encodeMMDBString("code"))
	buf.Write(encodeMMDBString(continentCode))

	// Metadata marker + metadata map(6)
	buf.WriteString("\xab\xcd\xefMaxMind.com")
	buf.WriteByte(0xe6)
	buf.Write(encodeMMDBString("binary_format_major_version"))
	buf.Write(encodeMMDBUint16(2))
	buf.Write(encodeMMDBString("binary_format_minor_version"))
	buf.Write(encodeMMDBUint16(0))
	buf.Write(encodeMMDBString("database_type"))
	buf.Write(encodeMMDBString("GeoLite2-Country"))
	buf.Write(encodeMMDBString("ip_version"))
	buf.Write(encodeMMDBUint16(4))
	buf.Write(encodeMMDBString("node_count"))
	buf.Write(encodeMMDBUint16(1))
	buf.Write(encodeMMDBString("record_size"))
	buf.Write(encodeMMDBUint16(24))
	return buf.Bytes()
}

func TestParseGeoMapAndMMDBLookup(t *testing.T) {
	m := ParseGeoMap(" GB = de , eu = nl , invalid ")
	if len(m) != 2 || m["gb"] != "de" || m["eu"] != "nl" {
		t.Fatalf("unexpected ParseGeoMap: %+v", m)
	}

	if _, err := OpenGeoIP("/nonexistent/geo.mmdb", nil); err == nil {
		t.Fatal("expected error opening missing mmdb")
	}

	mmdbPath := filepath.Join(t.TempDir(), "test.mmdb")
	if err := os.WriteFile(mmdbPath, buildMinimalTestMMDB("GB", "EU"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Direct country ISO fallback (no map) -> "gb"
	gRaw, err := OpenGeoIP(mmdbPath, nil)
	if err != nil {
		t.Fatalf("OpenGeoIP failed: %v", err)
	}
	defer gRaw.Close()
	if reg := gRaw.LookupRegion(net.ParseIP("198.51.100.10")); reg != "gb" {
		t.Fatalf("expected direct ISO 'gb', got %q", reg)
	}

	// Mapped country/continent + subnet override precedence on Router
	gMapped, err := OpenGeoIP(mmdbPath, ParseGeoMap("gb=de,eu=nl"))
	if err != nil {
		t.Fatal(err)
	}
	defer gMapped.Close()

	r := NewRouter(Config{
		SubnetRegions: map[string]string{"198.51.100.99": "tr"},
		GeoIP:         gMapped,
	})
	if reg := r.RegionForIP("198.51.100.10"); reg != "de" {
		t.Fatalf("expected MMDB mapped 'de', got %q", reg)
	}
	if reg := r.RegionForIP("198.51.100.99"); reg != "tr" {
		t.Fatalf("expected static subnet override 'tr', got %q", reg)
	}
}
