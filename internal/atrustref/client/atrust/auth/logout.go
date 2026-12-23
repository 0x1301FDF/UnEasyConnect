package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	diag "uneasyconnect/internal/diagnostic"
)

// Logout uses the latest cookie jar even after the tunnel context was canceled.
// Never follow a redirect or send a second logout request.
func (s *Session) Logout(ctx context.Context) error {
	if _, err := s.Snapshot(); err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]int64{"rnd": time.Now().UnixMilli()})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.baseURL+"/passport/v1/user/logout?"+WithSharedParams(nil).Encode(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json;charset=utf-8")
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-env", s.env)
	req.Header.Set("x-sdp-traceid", s.randSdpId())
	client := *s.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := diag.Do(s.ctx, &client, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("logout HTTP %d", resp.StatusCode)
	}
	var result struct {
		Code *int `json:"code"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil || result.Code == nil {
		return errors.New("invalid logout response")
	}
	if *result.Code != 0 {
		return fmt.Errorf("logout failed with code %d", *result.Code)
	}
	return nil
}
