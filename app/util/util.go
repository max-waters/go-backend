package util

import (
	"context"
	"crypto/rand"
	"encoding/base64"

	"github.com/google/uuid"
	"github.com/pkg/errors"
)

func GetContextValue[T any](ctx context.Context, key any) (T, error) {
	rawValue := ctx.Value(key)
	if rawValue == nil {
		return Zero[T](), nil
	}
	castValue, ok := rawValue.(T)
	if !ok {
		return Zero[T](), errors.Errorf("value is not of type %T", Zero[T]())
	}
	return castValue, nil
}

func Zero[A any]() A {
	return *new(A)
}

func AddressOf[A any](a A) *A {
	return &a
}

// GenerateRandomBytes returns securely generated random bytes.
// It will return an error if the system's secure random
// number generator fails to function correctly, in which
// case the caller should not continue.
func GenerateRandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	// Note that err == nil only if we read len(b) bytes.
	if err != nil {
		return nil, err
	}

	return b, nil
}

// GenerateRandomStringURLSafe returns a URL-safe, base64 encoded
// securely generated random string.
// It will return an error if the system's secure random
// number generator fails to function correctly, in which
// case the caller should not continue.
func GenerateRandomUrlSafeString(n int) (string, error) {
	b, err := GenerateRandomBytes(n)
	if err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(b), nil
}

func Map[A, B any](slice []A, f func(A) B) []B {
	bs := make([]B, len(slice))
	for i, a := range slice {
		bs[i] = f(a)
	}
	return bs
}

func Concat[A any](slices ...[]A) []A {
	concat := []A{}
	for _, slice := range slices {
		concat = append(concat, slice...)
	}
	return concat
}

func Deduplicate[A comparable](slice []A) []A {
	return MapKeys(SliceToSet(slice))
}

func SliceToSet[A comparable](slice []A) map[A]any {
	return SliceToMap(slice, func(a A) (A, any) { return a, nil })
}

func SliceToMap[A any, K comparable, V any](slice []A, f func(A) (K, V)) map[K]V {
	m := map[K]V{}
	for _, el := range slice {
		k, v := f(el)
		m[k] = v
	}
	return m
}

func MapKeys[K comparable, V any](set map[K]V) []K {
	keys := []K{}
	for key := range set {
		keys = append(keys, key)
	}
	return keys
}

// NoOpNotifier is an implementation of service.Notifier that does nothing.
type NoOpNotifier struct {
}

func (n *NoOpNotifier) EmailAccountVerificationToken(emailAddress string, userId uuid.UUID, tokenPlaintext string) error {
	return nil
}

func (n *NoOpNotifier) EmailPasswordResetToken(emailAddress string, userId uuid.UUID, tokenPlaintext string) error {
	return nil
}

func (n *NoOpNotifier) EmailMultipleRegistration(emailAddress string, userId uuid.UUID) error {
	return nil
}
