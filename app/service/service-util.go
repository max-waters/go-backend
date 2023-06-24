package service

import (
	"fmt"
	"math/rand"
	"time"

	"golang.org/x/crypto/bcrypt"
)

var (
	ErrInternal       = fmt.Errorf("internal error")
	ErrNotFound       = fmt.Errorf("not found")
	ErrForbidden      = fmt.Errorf("forbidden")
	ErrUnauthorized   = fmt.Errorf("unauthorized")
	ErrNotImplemented = fmt.Errorf("not implemented")
)

func CheckToken(hashedToken, plaintextToken string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hashedToken), []byte(plaintextToken))
	return err == nil
}

func HashToken(plaintextToken string) (string, error) {
	hashedTokenBytes, err := bcrypt.GenerateFromPassword([]byte(plaintextToken), BcryptCost)
	if err != nil {
		return "", fmt.Errorf("error hashing password: %w", err)
	}
	return string(hashedTokenBytes), err
}

func Wait(min, jitter time.Duration) func() {
	minTime := min + (time.Millisecond * time.Duration(rand.Float32()*float32(jitter.Milliseconds())))
	timer := time.After(minTime)
	return func() {
		<-timer
	}
}
