package services

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/polygonid/sh-id-platform/internal/cache"
	"github.com/polygonid/sh-id-platform/internal/log"
)

// DefaultQRBodyTTL is the default time to live for a QRcode body
const DefaultQRBodyTTL = 30 * 24 * time.Hour

// ErrQRCodeLinkNotFound is the error returned when a QR code link is not found in the QR storage
var ErrQRCodeLinkNotFound = errors.New("qr code link not found")

// QrStoreService implements the ports.QrStoreService interface.
// It provides methods to store and retrieve the body of QR codes and to provide support
// to the QR url shortener functionality
type QrStoreService struct {
	mx    sync.Mutex
	store cache.Cache
}

type payload struct {
	QrCode string `json:"qr_code"`
}

// NewQrStoreService creates a new QrStoreService instance.
func NewQrStoreService(store cache.Cache) *QrStoreService {
	return &QrStoreService{
		store: store,
	}
}

// Find retrieves the body of a QR code. Not finding an item is considered an error
func (s *QrStoreService) Find(ctx context.Context, id uuid.UUID) ([]byte, error) {
	var raw payload
	if found := s.store.Get(ctx, s.key(id), &raw); !found {
		log.Error(ctx, "qr code body not found. Tip: Recreate the Qr code again", "id", id.String())
		return nil, ErrQRCodeLinkNotFound
	}
	return []byte(raw.QrCode), nil
}

// Store stores the body of a QR code, creating a new unique ID for it and returning it.
func (s *QrStoreService) Store(ctx context.Context, qrCode []byte, ttl time.Duration) (uuid.UUID, error) {
	id := s.newID(ctx)
	if err := s.store.Set(ctx, s.key(id), payload{QrCode: string(qrCode)}, ttl); err != nil {
		log.Error(ctx, "error storing qr code body", "id", id.String(), "error", err, "qrCode", string(qrCode))
		return uuid.Nil, err
	}
	return id, nil
}

func (s *QrStoreService) key(id uuid.UUID) string {
	return "issuer-node:qr-code:" + id.String()
}

// newID generates a new unique ID for a QR code.
func (s *QrStoreService) newID(ctx context.Context) uuid.UUID {
	s.mx.Lock()
	defer s.mx.Unlock()
	for {
		id := uuid.New()
		// When the cache can not tell, take the ID anyway, as before: a UUID collision is practically impossible.
		if exists, err := s.store.Exists(ctx, s.key(id)); err != nil || !exists {
			return id
		}
	}
}
