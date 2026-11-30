package httpx

import (
	"context"
	"uuid"
)

type contextKey string

const (
	cspNonceContextKey  contextKey = "csp-nonce"
	requestIDContextKey contextKey = "request-id"
)

func WithCSPNonce(ctx context.Context, nonce string) context.Context {
	return context.WithValue(ctx, cspNonceContextKey, nonce)
}

func CSPNonce(ctx context.Context) string {
	nonce, _ := ctx.Value(cspNonceContextKey).(string)
	return nonce
}

func WithRequestID(ctx context.Context, requestID uuid.UUID) context.Context {
	return context.WithValue(ctx, requestIDContextKey, requestID)
}

func RequestID(ctx context.Context) (uuid.UUID, bool) {
	requestID, ok := ctx.Value(requestIDContextKey).(uuid.UUID)
	return requestID, ok
}
