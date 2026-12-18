package repo

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"gopkg.in/yaml.v3"
)

func chartArchiveForTest(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, data := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type chartRoundTrip func(*http.Request) (*http.Response, error)

func (f chartRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPublicChartLabelsAndURLs(t *testing.T) {
	for _, tc := range []struct{ label, name, version string }{
		{"ingress-nginx-4.12.0", "ingress-nginx", "4.12.0"},
		{"my_chart-1.2.3-rc.1_build.2", "my_chart", "1.2.3-rc.1+build.2"},
		{"invalid", "", ""},
	} {
		name, version, _ := ParsePublicChartLabel(tc.label)
		if name != tc.name || version != tc.version {
			t.Errorf("%q: got %q %q", tc.label, name, version)
		}
	}
	for _, raw := range []string{"http://charts.example.org", "https://127.0.0.1", "https://169.254.169.254", "https://localhost", "https://user:pass@charts.example.org", "https://charts.example.org/?token=x"} {
		if validatePublicChartURL(raw, true) == nil {
			t.Errorf("accepted unsafe source %q", raw)
		}
	}
	for _, ip := range []string{"10.0.0.1", "100.64.1.2", "192.0.2.1", "2001:db8::1", "::ffff:127.0.0.1"} {
		if publicChartIP(netip.MustParseAddr(ip)) {
			t.Errorf("accepted reserved address %s", ip)
		}
	}
	if err := validatePublicChartURL("oci://registry.example.org/charts", true); err != nil {
		t.Fatal(err)
	}
}

func TestPublicChartDownloadVerifiesArchive(t *testing.T) {
	archive := chartArchiveForTest(t, map[string]string{"demo/Chart.yaml": "name: demo\nversion: 1.2.3\n", "demo/values.yaml": "{}\n"})
	sum := sha256.Sum256(archive)
	digest := hex.EncodeToString(sum[:])
	for _, tc := range []struct {
		name, digest string
		wantErr      bool
	}{{"valid", digest, false}, {"bad-digest", strings.Repeat("0", 64), true}} {
		t.Run(tc.name, func(t *testing.T) {
			client := &PublicChartClient{HTTP: &http.Client{Transport: chartRoundTrip(func(r *http.Request) (*http.Response, error) {
				var body []byte
				switch r.URL.Path {
				case "/index.yaml":
					body = []byte(fmt.Sprintf("entries:\n  demo:\n    - version: 1.2.3\n      digest: %s\n      urls: [demo-1.2.3.tgz]\n", tc.digest))
				case "/demo-1.2.3.tgz":
					body = archive
				default:
					return nil, fmt.Errorf("unexpected path %s", r.URL.Path)
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}, nil
			})}}
			chart, got, err := client.Download(context.Background(), PublicChartReference{Name: "demo", Version: "1.2.3", Repository: "https://charts.example.org"}, t.TempDir())
			if (err != nil) != tc.wantErr {
				t.Fatalf("download: %v", err)
			}
			if err == nil {
				if got != digest {
					t.Fatalf("digest %q", got)
				}
				if _, err := os.Stat(filepath.Join(chart, "Chart.yaml")); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	unsafe := chartArchiveForTest(t, map[string]string{"demo/../../escape": "bad"})
	if _, err := extractPublicChart(unsafe, "demo", t.TempDir()); err == nil {
		t.Fatal("accepted path traversal")
	}
}

func TestPublicChartDiscoveryKeepsExactCandidates(t *testing.T) {
	client := &PublicChartClient{HTTP: &http.Client{Transport: chartRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "artifacthub.io" || r.URL.Query().Get("ts_query_web") != "demo" {
			t.Fatalf("unexpected discovery request %s", r.URL)
		}
		body := `{"packages":[{"name":"demo","repository":{"name":"publisher","url":"https://charts.example.org"}},{"name":"demo","repository":{"name":"publisher","url":"https://charts.example.org"}},{"name":"demo-extra","repository":{"url":"https://other.example.org"}},{"name":"demo","repository":{"url":"http://unsafe.example.org"}}]}`
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})}}
	refs, err := client.Discover(context.Background(), "demo", "1.2.3")
	if err != nil || len(refs) != 1 || refs[0].Version != "1.2.3" || refs[0].Repository != "https://charts.example.org" {
		t.Fatalf("discovery: %#v, %v", refs, err)
	}
}

func TestPublicOCIChartAnonymousAccessAndDigest(t *testing.T) {
	archive := chartArchiveForTest(t, map[string]string{"demo/Chart.yaml": "name: demo\nversion: 1.2.3\n"})
	sum := sha256.Sum256(archive)
	digest := hex.EncodeToString(sum[:])
	client := &PublicChartClient{HTTP: &http.Client{Transport: chartRoundTrip(func(r *http.Request) (*http.Response, error) {
		header := make(http.Header)
		status, body := 200, ""
		switch {
		case r.URL.Host == "auth.example.org":
			if r.URL.Query().Get("scope") != "repository:charts/demo:pull" {
				t.Fatalf("unexpected token scope: %s", r.URL)
			}
			body = `{"token":"anonymous"}`
		case r.URL.Path == "/v2/charts/demo/manifests/1.2.3":
			if r.Header.Get("Authorization") != "Bearer anonymous" {
				status = 401
				header.Set("WWW-Authenticate", `Bearer realm="https://auth.example.org/token",service="registry.example.org"`)
			} else {
				body = fmt.Sprintf(`{"layers":[{"mediaType":"application/vnd.cncf.helm.chart.content.v1.tar+gzip","digest":"sha256:%s","size":%d}]}`, digest, len(archive))
			}
		case r.URL.Path == "/v2/charts/demo/blobs/sha256:"+digest:
			if r.Header.Get("Authorization") != "Bearer anonymous" {
				t.Fatal("missing anonymous registry token")
			}
			body = string(archive)
		default:
			t.Fatalf("unexpected OCI request %s", r.URL)
		}
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}}
	_, got, err := client.Download(context.Background(), PublicChartReference{Name: "demo", Version: "1.2.3", Repository: "oci://registry.example.org/charts"}, t.TempDir())
	if err != nil || got != digest {
		t.Fatalf("OCI download: %q, %v", got, err)
	}
}

func TestPublicChartComparisonProducesMinimalProbePatch(t *testing.T) {
	workload := func(path, image string) map[string]any {
		return workloadForPublicTest(path, image)
	}
	f := analyzer.Finding{Namespace: "prod", ResourceKind: "Deployment", ResourceName: "api", Status: "ProbeFailure"}
	out, err := comparePublicWorkload(PublicChartComparison{}, f, workload("/wrong", "api:v1"), workload("/health", "api:v2"))
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Differences) != 2 || out.SuggestedPatch == "" {
		t.Fatalf("unexpected comparison: %#v", out)
	}
	var patch map[string]any
	if err := yaml.Unmarshal([]byte(out.SuggestedPatch), &patch); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.SuggestedPatch, "path: /health") || strings.Contains(out.SuggestedPatch, "port:") || strings.Contains(out.SuggestedPatch, "image:") {
		t.Fatalf("patch is not minimal: %s", out.SuggestedPatch)
	}
	if delta := publicProbeDelta(map[string]any{"httpGet": map[string]any{"httpHeaders": []any{"secret"}}}, map[string]any{"httpGet": map[string]any{}}); delta != nil {
		t.Fatalf("unexpected header patch: %#v", delta)
	}
}

func workloadForPublicTest(path, image string) map[string]any {
	return map[string]any{"kind": "Deployment", "metadata": map[string]any{"name": "api", "namespace": "prod"}, "spec": map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "api", "image": image, "readinessProbe": map[string]any{"httpGet": map[string]any{"path": path, "port": 9090}}}}}}}}
}

func TestPublicChartRenderAndCompare(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm is not installed")
	}
	archive := chartArchiveForTest(t, map[string]string{
		"demo/Chart.yaml":  "apiVersion: v2\nname: demo\nversion: 1.2.3\n",
		"demo/values.yaml": "path: /health\n",
		"demo/templates/deployment.yaml": `apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
      - name: api
        image: api:v1
        readinessProbe:
          httpGet:
            path: {{ .Values.path }}
            port: 9090
`,
	})
	sum := sha256.Sum256(archive)
	client := &PublicChartClient{HTTP: &http.Client{Transport: chartRoundTrip(func(r *http.Request) (*http.Response, error) {
		body := archive
		if r.URL.Path == "/index.yaml" {
			body = []byte(fmt.Sprintf("entries:\n  demo:\n    - version: 1.2.3\n      digest: %x\n      urls: [demo.tgz]\n", sum))
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}}
	f := analyzer.Finding{ResourceKind: "Deployment", ResourceName: "api", Namespace: "prod", Status: "ProbeFailure", GitOps: analyzer.GitOpsHints{HelmRelease: "api"}}
	out, err := client.Compare(context.Background(), PublicChartReference{Name: "demo", Version: "1.2.3", Repository: "https://charts.example.org"}, f, workloadForPublicTest("/wrong", "api:v1"), "", true)
	if err != nil || out.ValuesSource != "chart-defaults" || !strings.Contains(out.SuggestedPatch, "path: /health") {
		t.Fatalf("comparison: %#v, %v", out, err)
	}
	if len(out.ValuesKeyHints) == 0 || !strings.Contains(fmt.Sprint(out.ValuesKeyHints[0].Candidates), "path") {
		t.Fatalf("missing chart value hint: %#v", out.ValuesKeyHints)
	}
}

func TestPublicEnvComparisonExcludesSecrets(t *testing.T) {
	fields := publicEnvFields([]any{
		map[string]any{"name": "DB_HOST", "value": "postgres-svc"},
		map[string]any{"name": "DB_PASSWORD", "value": "secret"},
		map[string]any{"name": "DB_PORT", "valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "credentials", "key": "port"}}},
		map[string]any{"name": "API_TOKEN", "value": "secret"},
	})
	if len(fields) != 1 || fields["DB_HOST"] != "postgres-svc" {
		t.Fatalf("unexpected environment projection: %#v", fields)
	}
	if !publicEnvFailureMatches("connection to postgres failed", "DB_HOST") {
		t.Fatal("database endpoint failure was not matched")
	}
}
