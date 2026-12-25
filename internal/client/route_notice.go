package client

import "context"

type routeNoticeKey struct{}

// WithRouteNotice delivers a human-readable notice for this connection only.
// Profile names must stay out of diagnostic events.
func WithRouteNotice(ctx context.Context, show func(string)) context.Context {
	return context.WithValue(ctx, routeNoticeKey{}, show)
}

func RouteNotice(ctx context.Context, message string) {
	if show, _ := ctx.Value(routeNoticeKey{}).(func(string)); show != nil && message != "" {
		show(message)
	}
}
