package cache

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valkey-io/valkey-go"

	"github.com/polygonid/sh-id-platform/internal/config"
	"github.com/polygonid/sh-id-platform/internal/redis"
)

// An unknown provider used to give a nil cache, which panicked on first use: the services must not start with it.
func TestNewCacheClientRejectsAnUnknownProvider(t *testing.T) {
	for _, provider := range []string{"Redis", "memory", ""} {
		t.Run(provider, func(t *testing.T) {
			c, err := NewCacheClient(context.Background(), config.Configuration{Cache: config.Cache{Provider: provider}})
			assert.ErrorContains(t, err, "unknown ISSUER_CACHE_PROVIDER")
			assert.Nil(t, c)
		})
	}
}

// Exists must tell a missing key from a lookup that failed: the API token revocation list fails closed on the latter.
func TestExists(t *testing.T) {
	for name, newCache := range map[string]func(t *testing.T, addr string) Cache{
		"redis": func(t *testing.T, addr string) Cache {
			client, err := redis.Open(context.Background(), "redis://"+addr)
			require.NoError(t, err)
			t.Cleanup(func() { _ = client.Close() })
			return NewRedisCache(client)
		},
		"valkey": func(t *testing.T, addr string) Cache {
			// miniredis has no client-side caching.
			client, err := valkey.NewClient(valkey.ClientOption{InitAddress: []string{addr}, DisableCache: true})
			require.NoError(t, err)
			t.Cleanup(client.Close)
			return NewValKeyCache(client)
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			server := miniredis.RunT(t)
			c := newCache(t, server.Addr())

			exists, err := c.Exists(ctx, "missing")
			require.NoError(t, err)
			assert.False(t, exists)

			require.NoError(t, c.Set(ctx, "present", true, time.Minute))
			exists, err = c.Exists(ctx, "present")
			require.NoError(t, err)
			assert.True(t, exists)

			done, cancel := context.WithCancel(ctx)
			cancel()
			_, err = c.Exists(done, "present")
			assert.Error(t, err, "a done context is an error, not a missing key")

			server.Close()
			// valkey-go retries a read-only command until its context is done.
			unreachable, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			_, err = c.Exists(unreachable, "present")
			assert.Error(t, err, "an unreachable cache is an error, not a missing key")
		})
	}
}
