package repo

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// PublicChartReference identifies a reference chart without granting source write access.
type PublicChartReference struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	Repository string `json:"repository"`
	IndexURL   string `json:"indexURL,omitempty"`
}

var chartNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
var chartVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
var chartLabelPattern = regexp.MustCompile(`^(.+?)-([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:[+_][0-9A-Za-z.-]+)?)$`)

// ParsePublicChartLabel splits the Helm chart label, including prerelease versions.
func ParsePublicChartLabel(label string) (string, string, bool) {
	// Helm replaces '+' with '_' when putting a version in a Kubernetes label.
	m := chartLabelPattern.FindStringSubmatch(label)
	if len(m) != 3 || !chartNamePattern.MatchString(m[1]) {
		return "", "", false
	}
	return m[1], strings.ReplaceAll(m[2], "_", "+"), true
}

// PublicChartClient only retrieves HTTPS resources on public addresses. It checks
// redirects and resolves addresses again at connection time.
type PublicChartClient struct{ HTTP *http.Client }

func NewPublicChartClient() *PublicChartClient {
	transport := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("public chart host could not be resolved")
		}
		for _, ip := range ips {
			if !publicChartIP(ip) {
				return nil, errors.New("public chart host resolves to a nonpublic address")
			}
		}
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		for _, ip := range ips {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
		}
		return nil, errors.New("could not connect to public chart host")
	}}
	client := &http.Client{Transport: transport, Timeout: 45 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many chart redirects")
		}
		if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
			req.Header.Del("Authorization")
		}
		// Object stores commonly use signed query strings for archive redirects.
		clean := *req.URL
		clean.RawQuery, clean.Fragment = "", ""
		return validatePublicChartURL(clean.String(), false)
	}}
	return &PublicChartClient{HTTP: client}
}

func publicChartIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, prefix := range publicChartReserved {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

var publicChartReserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("64:ff9b::/96"),
}

func validatePublicChartURL(raw string, oci bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && !(oci && u.Scheme == "oci")) {
		return errors.New("chart source must be a public HTTPS or OCI URL without credentials, query, or fragment")
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return errors.New("chart source must use a public host")
	}
	if port := u.Port(); port != "" && port != "443" {
		return errors.New("chart source must use the HTTPS port")
	}
	if ip, err := netip.ParseAddr(host); err == nil && !publicChartIP(ip) {
		return errors.New("chart source must use a public address")
	}
	return nil
}

func (c *PublicChartClient) get(ctx context.Context, raw string, limit int64) ([]byte, error) {
	if err := validatePublicChartURL(raw, false); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, errors.New("public chart request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("public chart request returned HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("public chart response is unreadable or exceeds the size limit")
	}
	return b, nil
}

// Discover searches Artifact Hub for exact chart names. Results are candidates,
// since chart labels do not establish the publisher or repository.
func (c *PublicChartClient) Discover(ctx context.Context, name, version string) ([]PublicChartReference, error) {
	if !chartNamePattern.MatchString(name) || !chartVersionPattern.MatchString(version) {
		return nil, errors.New("a chart name and exact semantic version are required")
	}
	q := url.Values{"kind": {"0"}, "ts_query_web": {name}, "limit": {"60"}, "facets": {"false"}}
	// The query is constructed here, so it contains only the public chart name.
	raw := "https://artifacthub.io/api/v1/packages/search?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, errors.New("Artifact Hub search failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Artifact Hub search returned HTTP %d", resp.StatusCode)
	}
	var result struct {
		Packages []struct {
			Name       string `json:"name"`
			Repository struct {
				Name string `json:"name"`
				URL  string `json:"url"`
			} `json:"repository"`
		} `json:"packages"`
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
	if err != nil || len(data) > 2<<20 || json.Unmarshal(data, &result) != nil {
		return nil, errors.New("Artifact Hub search response is invalid")
	}
	seen := map[string]bool{}
	refs := []PublicChartReference{}
	for _, p := range result.Packages {
		if !strings.EqualFold(p.Name, name) || validatePublicChartURL(p.Repository.URL, true) != nil || seen[p.Repository.URL] {
			continue
		}
		seen[p.Repository.URL] = true
		link := ""
		if chartNamePattern.MatchString(p.Repository.Name) {
			link = "https://artifacthub.io/packages/helm/" + url.PathEscape(p.Repository.Name) + "/" + url.PathEscape(p.Name)
		}
		refs = append(refs, PublicChartReference{Name: p.Name, Version: version, Repository: p.Repository.URL, IndexURL: link})
	}
	return refs, nil
}

// Download retrieves the exact chart version and safely expands it beneath dir.
// The returned digest identifies the downloaded package for the comparison report.
func (c *PublicChartClient) Download(ctx context.Context, ref PublicChartReference, dir string) (string, string, error) {
	if !chartNamePattern.MatchString(ref.Name) || !chartVersionPattern.MatchString(ref.Version) {
		return "", "", errors.New("chart name and exact semantic version are required")
	}
	if err := validatePublicChartURL(ref.Repository, true); err != nil {
		return "", "", err
	}
	var archive []byte
	if strings.HasPrefix(ref.Repository, "oci://") {
		var err error
		archive, err = c.ociChart(ctx, ref)
		if err != nil {
			return "", "", err
		}
	} else {
		indexURL := strings.TrimRight(ref.Repository, "/") + "/index.yaml"
		data, err := c.get(ctx, indexURL, 32<<20)
		if err != nil {
			return "", "", err
		}
		var index struct {
			Entries map[string][]struct {
				Version string   `yaml:"version"`
				URLs    []string `yaml:"urls"`
				Digest  string   `yaml:"digest"`
			} `yaml:"entries"`
		}
		if yaml.Unmarshal(data, &index) != nil {
			return "", "", errors.New("invalid Helm repository index")
		}
		var matches []struct {
			Version string   `yaml:"version"`
			URLs    []string `yaml:"urls"`
			Digest  string   `yaml:"digest"`
		}
		for _, e := range index.Entries[ref.Name] {
			if e.Version == ref.Version {
				matches = append(matches, e)
			}
		}
		if len(matches) != 1 || len(matches[0].URLs) == 0 {
			return "", "", errors.New("exact chart version was not uniquely found in repository index")
		}
		base, _ := url.Parse(indexURL)
		relative, err := url.Parse(matches[0].URLs[0])
		if err != nil {
			return "", "", errors.New("invalid chart archive URL")
		}
		archive, err = c.get(ctx, base.ResolveReference(relative).String(), helmBundleLimit)
		if err != nil {
			return "", "", err
		}
		if want := strings.TrimPrefix(strings.ToLower(matches[0].Digest), "sha256:"); want != "" {
			sum := sha256.Sum256(archive)
			if hex.EncodeToString(sum[:]) != want {
				return "", "", errors.New("chart archive digest does not match repository index")
			}
		}
	}
	sum := sha256.Sum256(archive)
	chartDir, err := extractPublicChart(archive, ref.Name, dir)
	if err != nil {
		return "", "", err
	}
	var meta struct {
		Name    string `yaml:"name"`
		Version string `yaml:"version"`
	}
	b, err := os.ReadFile(filepath.Join(chartDir, "Chart.yaml"))
	if err != nil || yaml.Unmarshal(b, &meta) != nil || meta.Name != ref.Name || meta.Version != ref.Version {
		return "", "", errors.New("downloaded chart metadata differs from the requested name and version")
	}
	return chartDir, hex.EncodeToString(sum[:]), nil
}

func extractPublicChart(data []byte, name, dir string) (string, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return "", errors.New("invalid chart archive")
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	total := int64(0)
	seen := map[string]bool{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", errors.New("invalid chart archive")
		}
		clean := path.Clean(h.Name)
		if clean != name && !strings.HasPrefix(clean, name+"/") || path.IsAbs(h.Name) || strings.Contains(h.Name, "\\") || seen[clean] {
			return "", errors.New("unsafe chart archive path")
		}
		seen[clean] = true
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if h.Typeflag != tar.TypeReg || h.Size < 0 || h.Size > helmBundleLimit {
			return "", errors.New("unsupported chart archive entry")
		}
		total += h.Size
		if total > helmBundleLimit {
			return "", errors.New("expanded chart exceeds size limit")
		}
		dest := filepath.Join(dir, filepath.FromSlash(clean))
		if err = os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
			return "", err
		}
		f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return "", err
		}
		_, err = io.CopyN(f, tr, h.Size)
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			return "", errors.New("could not extract chart archive")
		}
	}
	return filepath.Join(dir, name), nil
}

func (c *PublicChartClient) ociChart(ctx context.Context, ref PublicChartReference) ([]byte, error) {
	u, _ := url.Parse(ref.Repository)
	repository := strings.Trim(u.Path, "/")
	if repository == "" || path.Base(repository) != ref.Name {
		repository = strings.Trim(repository+"/"+ref.Name, "/")
	}
	for _, part := range strings.Split(repository, "/") {
		if !chartNamePattern.MatchString(part) || part == ".." || part == "." {
			return nil, errors.New("invalid OCI chart repository")
		}
	}
	base := "https://" + u.Host + "/v2/" + repository
	request := func(target, token, accept string, limit int64) ([]byte, http.Header, int, error) {
		if err := validatePublicChartURL(target, false); err != nil {
			return nil, nil, 0, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, nil, 0, err
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return nil, nil, 0, errors.New("public OCI request failed")
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil || int64(len(data)) > limit {
			return nil, nil, 0, errors.New("OCI response exceeds limit")
		}
		return data, resp.Header, resp.StatusCode, nil
	}
	manifestURL := base + "/manifests/" + url.PathEscape(strings.ReplaceAll(ref.Version, "+", "_"))
	accept := "application/vnd.oci.image.manifest.v1+json"
	data, headers, status, err := request(manifestURL, "", accept, 2<<20)
	if err != nil {
		return nil, err
	}
	token := ""
	if status == http.StatusUnauthorized {
		challenge := headers.Get("WWW-Authenticate")
		params, ok := parseBearerChallenge(challenge)
		if !ok {
			return nil, errors.New("OCI registry does not allow anonymous chart access")
		}
		realm, err := url.Parse(params["realm"])
		if err != nil || validatePublicChartURL(params["realm"], false) != nil {
			return nil, errors.New("invalid OCI token endpoint")
		}
		q := realm.Query()
		if params["service"] != "" {
			q.Set("service", params["service"])
		}
		q.Set("scope", "repository:"+repository+":pull")
		realm.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
		if err != nil {
			return nil, err
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return nil, errors.New("OCI anonymous token request failed")
		}
		defer resp.Body.Close()
		var t struct {
			Token       string `json:"token"`
			AccessToken string `json:"access_token"`
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
		if err != nil || len(raw) > 1<<20 || resp.StatusCode != 200 || json.Unmarshal(raw, &t) != nil {
			return nil, errors.New("OCI anonymous token unavailable")
		}
		token = t.Token
		if token == "" {
			token = t.AccessToken
		}
		if token == "" {
			return nil, errors.New("OCI anonymous token missing")
		}
		data, _, status, err = request(manifestURL, token, accept, 2<<20)
		if err != nil {
			return nil, err
		}
	}
	if status != 200 {
		return nil, fmt.Errorf("OCI manifest returned HTTP %d", status)
	}
	var manifest struct {
		Layers []struct {
			MediaType string `json:"mediaType"`
			Digest    string `json:"digest"`
			Size      int64  `json:"size"`
		} `json:"layers"`
	}
	if json.Unmarshal(data, &manifest) != nil {
		return nil, errors.New("invalid OCI manifest")
	}
	digest := ""
	for _, layer := range manifest.Layers {
		if layer.MediaType == "application/vnd.cncf.helm.chart.content.v1.tar+gzip" {
			if digest != "" || layer.Size < 0 || layer.Size > helmBundleLimit {
				return nil, errors.New("invalid OCI chart layer")
			}
			digest = layer.Digest
		}
	}
	if !regexp.MustCompile(`^sha256:[a-f0-9]{64}$`).MatchString(digest) {
		return nil, errors.New("OCI chart layer digest missing")
	}
	blob, _, status, err := request(base+"/blobs/"+digest, token, "", helmBundleLimit)
	if err != nil {
		return nil, err
	}
	if status != 200 {
		return nil, fmt.Errorf("OCI chart blob returned HTTP %d", status)
	}
	sum := sha256.Sum256(blob)
	if "sha256:"+hex.EncodeToString(sum[:]) != digest {
		return nil, errors.New("OCI chart digest mismatch")
	}
	return blob, nil
}

var bearerParamPattern = regexp.MustCompile(`([a-zA-Z_]+)="([^"]*)"`)

func parseBearerChallenge(value string) (map[string]string, bool) {
	if !strings.HasPrefix(strings.ToLower(value), "bearer ") {
		return nil, false
	}
	out := map[string]string{}
	for _, m := range bearerParamPattern.FindAllStringSubmatch(value, -1) {
		out[strings.ToLower(m[1])] = m[2]
	}
	return out, out["realm"] != ""
}
