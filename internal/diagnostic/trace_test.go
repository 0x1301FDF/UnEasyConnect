package diagnostic

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

type failTransport struct{}

func (failTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("private-transport")
}

func TestDoDoesNotShareURLOrRawErrors(t *testing.T) {
	var got strings.Builder
	ctx := Start(WithSink(context.Background(), func(s string) { got.WriteString(s) }), "atrust")
	req, _ := http.NewRequest("GET", "https://private-host/private-path?ticket=private-token", nil)
	req.Header.Set("Authorization", "private-header")
	_, err := Do(ctx, &http.Client{Transport: failTransport{}}, req)
	if err == nil || strings.Contains(got.String(), "private") || !strings.Contains(got.String(), "endpoint=other") {
		t.Fatal(got.String())
	}
}
