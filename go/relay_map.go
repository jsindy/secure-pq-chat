package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const defaultDERPMapURL = "https://tailcat.dev/derpmap.json"

type relayMapEndpoint struct {
	derpURL  string
	host     string
	ipv4     string
	ipv6     string
	stunPort uint16
}

type derpMapJSON struct {
	Regions map[string]*derpRegionJSON `json:"Regions"`
}

type derpRegionJSON struct {
	Nodes []*derpNodeJSON `json:"Nodes"`
}

type derpNodeJSON struct {
	HostName string `json:"HostName"`
	CertName string `json:"CertName"`
	IPv4     string `json:"IPv4"`
	IPv6     string `json:"IPv6"`
	DERPPort int    `json:"DERPPort"`
	STUNPort int    `json:"STUNPort"`
	STUNOnly bool   `json:"STUNOnly"`
}

func relayEndpointForRegion(ctx context.Context, mapURL string, region uint16, cfg *tls.Config) (relayMapEndpoint, error) {
	if region == 0 {
		return relayMapEndpoint{}, errors.New("invalid relay region")
	}
	u, err := url.Parse(mapURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return relayMapEndpoint{}, errors.New("trusted relay map must be an HTTPS URL")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = cfg
	defer tr.CloseIdleConnections()
	h := &http.Client{
		Transport: tr,
		Timeout:   8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("relay map redirect refused")
		},
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, mapURL, nil)
	if err != nil {
		return relayMapEndpoint{}, err
	}
	res, err := h.Do(r)
	if err != nil {
		return relayMapEndpoint{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return relayMapEndpoint{}, errors.New("relay map not available")
	}
	buf, err := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if err != nil || len(buf) > 1<<20 {
		return relayMapEndpoint{}, errors.New("relay map exceeds read limit")
	}
	var dm derpMapJSON
	if json.Unmarshal(buf, &dm) != nil {
		return relayMapEndpoint{}, errors.New("invalid relay map JSON")
	}
	rr := dm.Regions[strconv.Itoa(int(region))]
	if rr == nil {
		return relayMapEndpoint{}, errors.New("relay region missing from trusted map")
	}
	for j, n := range rr.Nodes {
		if j >= 16 {
			break
		}
		if n == nil || n.STUNOnly {
			continue
		}
		host := n.HostName
		if len(host) < 1 || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") ||
			strings.IndexFunc(host, func(c rune) bool {
				return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-')
			}) >= 0 ||
			n.CertName != "" && n.CertName != host {
			continue
		}
		port := n.DERPPort
		if port == 0 {
			port = 443
		}
		if port < 1 || port > 65535 {
			continue
		}
		var stunPort uint16 = 3478
		if n.STUNPort < 0 {
			stunPort = 0
		} else if n.STUNPort >= 1 && n.STUNPort <= 65535 {
			stunPort = uint16(n.STUNPort)
		}
		ep := relayMapEndpoint{
			derpURL:  (&url.URL{Scheme: "https", Host: net.JoinHostPort(host, strconv.Itoa(port)), Path: "/derp"}).String(),
			host:     host,
			stunPort: stunPort,
		}
		if ip4 := net.ParseIP(n.IPv4); ip4 != nil && ip4.To4() != nil {
			ep.ipv4 = ip4.To4().String()
		}
		if ip6 := net.ParseIP(n.IPv6); ip6 != nil && ip6.To4() == nil {
			ep.ipv6 = ip6.String()
		}
		return ep, nil
	}
	return relayMapEndpoint{}, errors.New("relay region has no usable node")
}
