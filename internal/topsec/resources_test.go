package topsec

import (
	"context"
	"os"
	"testing"
)

func TestPortalResources(t *testing.T) {
	r, e := ParsePortalResources([]byte(`[{name:"test",ip:"192.0.2.1",port:"443",module:"na",desc:"a:b"}]`))
	if e != nil || len(r) != 1 || r[0].IP != "192.0.2.1" {
		t.Fatal(e)
	}
	for _, b := range []string{`null`, `{}`, `[alert(1)]`, `[{name:"x"}];run()`, `[{port:443}]`} {
		if _, e := ParsePortalResources([]byte(b)); e == nil {
			t.Fatal("accepted invalid response")
		}
	}
	c := &Client{}
	if _, e := c.FetchPortalResources(context.Background()); e == nil {
		t.Fatal("unauthenticated read")
	}
}
func TestPrivateResourceCapture(t *testing.T) {
	p := os.Getenv("TOPSEC_RESOURCE_CAPTURE")
	if p == "" {
		t.Skip("optional local capture")
	}
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	r, e := ParsePortalResources(b)
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("parsed %d portal resources; values withheld", len(r))
}
