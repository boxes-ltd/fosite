// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/hashicorp/go-retryablehttp"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const remoteFetchLimit = 10 * 1024 * 1024

// countingReader serves size bytes of filler and counts how many were read.
type countingReader struct {
	size, read int64
}

func (r *countingReader) Read(p []byte) (int, error) {
	if r.read >= r.size {
		return 0, io.EOF
	}
	n := int64(len(p))
	if remaining := r.size - r.read; n > remaining {
		n = remaining
	}
	for i := range p[:n] {
		p[i] = 'a'
	}
	r.read += n
	return int(n), nil
}

// remoteTransport answers every request with a body built by newBody, and records the request's context.
type remoteTransport struct {
	newBody func() io.Reader
	calls   int
	ctxErr  error
}

func (t *remoteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	t.calls++
	t.ctxErr = r.Context().Err()
	if t.ctxErr != nil {
		return nil, t.ctxErr
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(t.newBody()), Request: r}, nil
}

func (t *remoteTransport) client() *retryablehttp.Client {
	c := retryablehttp.NewClient()
	c.Logger = nil
	c.RetryMax = 0
	c.HTTPClient.Transport = t
	return c
}

// A key set larger than the limit is refused after reading no more than the limit.
func TestJWKSFetcherStopsReadingAtTheLimit(t *testing.T) {
	filler := &countingReader{size: 2 * remoteFetchLimit}
	transport := &remoteTransport{newBody: func() io.Reader {
		return io.MultiReader(strings.NewReader(`{"keys":[],"pad":"`), filler, strings.NewReader(`"}`))
	}}
	fetcher := NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(transport.client()))

	_, err := fetcher.Resolve(context.Background(), "https://keys.example/jwks.json", true)

	require.Error(t, err)
	assert.LessOrEqual(t, filler.read, int64(remoteFetchLimit))
}

func requestURIFetch(t *testing.T, ctx context.Context, transport *remoteTransport) error {
	location := "https://client.example/request.jwt"
	f := &Fosite{Config: &Config{HTTPClient: transport.client(), JWKSFetcherStrategy: NewDefaultJWKSFetcherStrategy()}}
	req := &AuthorizeRequest{Request: Request{
		Client: &DefaultOpenIDConnectClient{JSONWebKeys: &jose.JSONWebKeySet{}, RequestURIs: []string{location}},
		Form:   url.Values{"scope": {"openid"}, "request_uri": {location}},
	}}
	return f.authorizeRequestParametersFromOpenIDConnectRequest(ctx, req, false)
}

// A request object larger than the limit is read no further than the limit.
func TestRequestURIFetchStopsReadingAtTheLimit(t *testing.T) {
	filler := &countingReader{size: 2 * remoteFetchLimit}
	transport := &remoteTransport{newBody: func() io.Reader { return filler }}

	err := requestURIFetch(t, context.Background(), transport)

	require.Error(t, err)
	assert.LessOrEqual(t, filler.read, int64(remoteFetchLimit))
}

// The request_uri fetch is made under the request's context, so a cancelled request doesn't fetch.
func TestRequestURIFetchUsesTheRequestContext(t *testing.T) {
	transport := &remoteTransport{newBody: func() io.Reader { return strings.NewReader("not a request object") }}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := requestURIFetch(t, ctx, transport)

	assert.True(t, errors.Is(err, ErrInvalidRequestURI), "%+v", err)
	if transport.calls > 0 {
		assert.ErrorIs(t, transport.ctxErr, context.Canceled)
	}
}
