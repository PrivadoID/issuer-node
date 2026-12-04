package errors

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The handler runs behind a real server on purpose: httptest.ResponseRecorder.Header() returns the live header map,
// so it would also show headers set after WriteHeader, which a real server never sends.
func TestResponseErrorHandlerFunc(t *testing.T) {
	for _, tc := range []struct {
		name           string
		err            error
		expectedStatus int
		expectedBody   string
	}{
		{
			name:           "auth error",
			err:            AuthError{Err: errors.New("unauthorized")},
			expectedStatus: http.StatusUnauthorized,
			expectedBody:   `"Unauthorized"`,
		},
		{
			name:           "other error",
			err:            errors.New("boom"),
			expectedStatus: http.StatusInternalServerError,
			expectedBody:   "boom",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ResponseErrorHandlerFunc(w, r, tc.err)
			}))
			defer srv.Close()

			resp, err := http.Get(srv.URL)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()

			body := new(strings.Builder)
			_, err = io.Copy(body, resp.Body)
			require.NoError(t, err)

			assert.Equal(t, tc.expectedStatus, resp.StatusCode)
			assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
			assert.Equal(t, tc.expectedBody, body.String())
			// No Basic challenge: a browser would show its own login window and keep the login (see
			// ResponseErrorHandlerFunc).
			assert.Empty(t, resp.Header.Values("WWW-Authenticate"))
		})
	}
}
