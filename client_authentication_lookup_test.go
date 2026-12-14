// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "github.com/ory/fosite"
	"github.com/ory/fosite/storage"
)

type failingClientStore struct {
	*storage.MemoryStore
	err error
}

func (s *failingClientStore) GetClient(context.Context, string) (Client, error) {
	return nil, s.err
}

func authenticateWithFailingLookup(t *testing.T, lookupErr error) error {
	f := &Fosite{
		Store:  &failingClientStore{MemoryStore: storage.NewMemoryStore(), err: lookupErr},
		Config: &Config{ClientSecretsHasher: &BCrypt{&Config{HashCost: 6}}},
	}
	request := &http.Request{Header: http.Header{}}
	request.SetBasicAuth("client", "secret")

	_, err := f.AuthenticateClient(context.Background(), request, url.Values{})
	require.Error(t, err)
	return err
}

// A store that reports a server error, such as a failed database read, is answered as one, not as an unknown client.
func TestAuthenticateClientPassesOnAServerErrorFromTheClientLookup(t *testing.T) {
	err := authenticateWithFailingLookup(t, ErrServerError.WithWrap(errors.New("datastore unavailable")))

	assert.ErrorIs(t, err, ErrServerError)
	assert.NotErrorIs(t, err, ErrInvalidClient)
	assert.Equal(t, http.StatusInternalServerError, ErrorToRFC6749Error(err).StatusCode())
}

// Any other lookup failure still means the client could not be authenticated.
func TestAuthenticateClientAnswersOtherLookupFailuresAsAnInvalidClient(t *testing.T) {
	for name, lookupErr := range map[string]error{
		"not found": ErrNotFound,
		"plain":     errors.New("no such client"),
	} {
		t.Run(name, func(t *testing.T) {
			err := authenticateWithFailingLookup(t, lookupErr)

			assert.ErrorIs(t, err, ErrInvalidClient)
			assert.Equal(t, http.StatusUnauthorized, ErrorToRFC6749Error(err).StatusCode())
		})
	}
}

// A revocation whose client can't be looked up must not report the token revoked.
func TestARevocationWhoseClientLookupFailsIsAServerError(t *testing.T) {
	f := &Fosite{
		Store:  &failingClientStore{MemoryStore: storage.NewMemoryStore(), err: ErrServerError.WithWrap(errors.New("datastore unavailable"))},
		Config: &Config{ClientSecretsHasher: &BCrypt{&Config{HashCost: 6}}},
	}
	request := httptest.NewRequest(http.MethodPost, "/revoke", strings.NewReader(url.Values{"token": {"token"}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth("client", "secret")
	recorder := httptest.NewRecorder()

	f.WriteRevocationResponse(context.Background(), recorder, f.NewRevocationRequest(context.Background(), request))

	assert.Equal(t, http.StatusInternalServerError, recorder.Code)
	assert.Contains(t, recorder.Body.String(), `"error":"server_error"`)
}
