package auth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestTrustCurrentDeviceUsesGatewaySelfID(t *testing.T) {
	s := &Session{deviceID: "client-local-id"}
	if _, err := s.QueryDevice(); err == nil {
		t.Fatal("query allowed before login")
	}
	if err := s.TrustDevice([]string{"client-local-id"}); err == nil {
		t.Fatal("trust allowed before login")
	}
	var trustCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/security/queryDevice":
			// The gateway issues its own identifier, not the client's deviceID.
			fmt.Fprint(w, `{"code":0,"data":{"selfId":"gateway-assigned-id","deviceTrusted":false}}`)
		case "/passport/v1/security/trustDevice":
			var body struct {
				IDList []string `json:"idList"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || len(body.IDList) != 1 || body.IDList[0] != "gateway-assigned-id" {
				t.Error("trusted the wrong identifier", body.IDList)
			}
			trustCalls.Add(1)
			fmt.Fprint(w, `{"code":0}`)
		default:
			t.Error(r.URL.Path)
		}
	}))
	defer srv.Close()
	s = newTLSTestSession(srv)
	s.deviceID, s.loginActive = "client-local-id", true
	if _, err := s.QueryDevice(); err != nil {
		t.Fatal(err)
	}
	if err := s.TrustDevice([]string{"gateway-assigned-id"}); err != nil {
		t.Fatal(err)
	}
	if trustCalls.Load() != 1 {
		t.Fatal("missing trust call")
	}
}
