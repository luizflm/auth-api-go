package auth

import "context"

type accessTokenKey struct{}

func WithAccessToken(ctx context.Context, token SignedToken) context.Context {
	return context.WithValue(ctx, accessTokenKey{}, token)
}

func AccessTokenFromContext(ctx context.Context) (SignedToken, bool) {
	token, ok := ctx.Value(accessTokenKey{}).(SignedToken)
	return token, ok
}
