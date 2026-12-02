package routing

import (
	"net"
	"strings"

	"github.com/oschwald/maxminddb-golang"
)

// GeoIPResolver resolves client IP addresses to Lambda Edge region codes using a MaxMind .mmdb database.
type GeoIPResolver struct {
	db        *maxminddb.Reader
	regionMap map[string]string
}

type mmdbCountryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	Continent struct {
		Code string `maxminddb:"code"`
	} `maxminddb:"continent"`
}

// OpenGeoIP opens a MaxMind .mmdb file (Country or City) and applies optional country/continent -> region overrides.
func OpenGeoIP(mmdbPath string, regionMap map[string]string) (*GeoIPResolver, error) {
	db, err := maxminddb.Open(mmdbPath)
	if err != nil {
		return nil, err
	}
	norm := make(map[string]string, len(regionMap))
	for k, v := range regionMap {
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.ToLower(strings.TrimSpace(v))
		if k != "" && v != "" {
			norm[k] = v
		}
	}
	return &GeoIPResolver{db: db, regionMap: norm}, nil
}

// LookupRegion maps ip to a Lambda Edge region using country ISO code, continent fallback, or direct ISO code.
func (g *GeoIPResolver) LookupRegion(ip net.IP) string {
	if g == nil || g.db == nil || ip == nil {
		return ""
	}
	var rec mmdbCountryRecord
	if err := g.db.Lookup(ip, &rec); err != nil {
		return ""
	}
	country := strings.ToLower(strings.TrimSpace(rec.Country.ISOCode))
	continent := strings.ToLower(strings.TrimSpace(rec.Continent.Code))
	if country != "" {
		if mapped, ok := g.regionMap[country]; ok {
			return mapped
		}
	}
	if continent != "" {
		if mapped, ok := g.regionMap[continent]; ok {
			return mapped
		}
	}
	return country
}

// Close closes the underlying MMDB reader.
func (g *GeoIPResolver) Close() error {
	if g == nil || g.db == nil {
		return nil
	}
	return g.db.Close()
}

// ParseGeoMap parses comma-separated "country_or_continent=region" pairs (e.g. "gb=de,eu=nl,na=us").
func ParseGeoMap(raw string) map[string]string {
	out := make(map[string]string)
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if ok {
			k = strings.ToLower(strings.TrimSpace(k))
			v = strings.ToLower(strings.TrimSpace(v))
			if k != "" && v != "" {
				out[k] = v
			}
		}
	}
	return out
}
