package evidencetools

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFindListenersReportsStaticSitesNotDeploymentExposure(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", "testdata", "srvprod"))
	must(t, err)
	s, err := NewSession(SessionConfig{SnapshotRoot: root, Strict: true, AllowToolchain: true, Audit: NopAudit{}})
	must(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	obs, err := s.findListeners(ctx)
	must(t, err)
	data, ok := obs.Data.(listenerSitesData)
	if !ok || data.Count != len(data.Sites) {
		t.Fatalf("malformed listener sites: %#v", obs.Data)
	}
	want := map[string]bool{"net.Listen": true, "net.Listener.Accept": true}
	for _, site := range data.Sites {
		if !want[site.Target] || site.Function != "serve" || site.Kind != "listener" {
			t.Errorf("unexpected listener observation: %+v", site)
		}
		delete(want, site.Target)
	}
	if len(want) != 0 {
		t.Fatalf("missing listener observations: %v", want)
	}
	limitations := strings.Join(obs.Limitations, "\n")
	if !strings.Contains(limitations, "loaded product packages only") || !strings.Contains(limitations, "not proof of deployment exposure") {
		t.Fatalf("listener observation lost its static-source boundary: %s", limitations)
	}
}
