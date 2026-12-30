package routes

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"netsocial/types"

	"github.com/gocolly/colly/v2"
)

const maxPreviewImages = 10

// Ranges that netip's own predicates do not cover but that must not be reached.
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT, Tailscale
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64
	netip.MustParsePrefix("64:ff9b:1::/48"), // local NAT64
	netip.MustParsePrefix("2002::/16"),      // 6to4
	netip.MustParsePrefix("2001::/32"),      // Teredo
}

func isPublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

// publicOnly runs after DNS resolution, for every connection including those
// made for redirects, so neither redirects nor DNS tricks can reach private hosts.
func publicOnly(_, address string, _ syscall.RawConn) error {
	addr, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if !isPublicIP(addr.Addr()) || (addr.Port() != 80 && addr.Port() != 443) {
		return errors.New("destination not allowed")
	}
	return nil
}

var previewTransport = &http.Transport{
	Proxy:                 nil, // a proxy would bypass the address check
	DialContext:           (&net.Dialer{Timeout: 5 * time.Second, Control: publicOnly}).DialContext,
	TLSHandshakeTimeout:   5 * time.Second,
	ResponseHeaderTimeout: 5 * time.Second,
	MaxIdleConns:          20,
	IdleConnTimeout:       30 * time.Second,
}

// ExtractLinkPreview handles the extraction of link previews
func ExtractLinkPreview(w http.ResponseWriter, r *http.Request) {
	urlParam := r.URL.Query().Get("url")
	if urlParam == "" {
		http.Error(w, `{"error": "URL parameter is required"}`, http.StatusBadRequest)
		return
	}

	parsedURL, err := url.Parse(urlParam)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		http.Error(w, `{"error": "Invalid URL"}`, http.StatusBadRequest)
		return
	}

	crawler := colly.NewCollector(colly.MaxBodySize(2 << 20))
	crawler.WithTransport(previewTransport)
	crawler.SetRequestTimeout(10 * time.Second)

	linkPreview := types.LinkPreview{
		URL:    urlParam,
		Domain: parsedURL.Host,
		Images: []string{},
	}
	setIfEmpty := func(dst *string, value string) {
		if *dst == "" {
			*dst = strings.TrimSpace(value)
		}
	}
	addImage := func(e *colly.HTMLElement, src string) {
		if src = e.Request.AbsoluteURL(src); isWebURL(src) && len(linkPreview.Images) < maxPreviewImages {
			linkPreview.Images = append(linkPreview.Images, src)
		}
	}

	crawler.OnHTML("head title", func(e *colly.HTMLElement) { setIfEmpty(&linkPreview.Title, e.Text) })
	crawler.OnHTML("meta[name='description']", func(e *colly.HTMLElement) {
		setIfEmpty(&linkPreview.Description, e.Attr("content"))
	})
	crawler.OnHTML("meta[property='og:title']", func(e *colly.HTMLElement) {
		setIfEmpty(&linkPreview.Title, e.Attr("content"))
	})
	crawler.OnHTML("meta[property='og:description']", func(e *colly.HTMLElement) {
		setIfEmpty(&linkPreview.Description, e.Attr("content"))
	})
	crawler.OnHTML("meta[property='og:image']", func(e *colly.HTMLElement) { addImage(e, e.Attr("content")) })
	crawler.OnHTML("img[src]", func(e *colly.HTMLElement) { addImage(e, e.Attr("src")) })

	if err := crawler.Visit(urlParam); err != nil {
		http.Error(w, `{"error": "Failed to fetch the URL"}`, http.StatusUnprocessableEntity)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(linkPreview)
}
