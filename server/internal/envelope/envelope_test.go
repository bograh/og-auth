package envelope

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"
)

func newSealer(t *testing.T) (*Sealer, []byte) {
	t.Helper()
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	kp, err := NewLocalKeyProvider(key)
	if err != nil {
		t.Fatal(err)
	}
	return New(kp), key
}

func TestRoundTrip(t *testing.T) {
	s, _ := newSealer(t)
	ctx := context.Background()
	for _, pt := range [][]byte{nil, []byte("x"), bytes.Repeat([]byte("totp-seed"), 500)} {
		sealed, err := s.Seal(ctx, pt, []byte("mfa_factors:1"))
		if err != nil {
			t.Fatal(err)
		}
		if len(pt) >= 16 && bytes.Contains(sealed, pt) { // short inputs can occur by chance
			t.Fatal("ciphertext contains plaintext")
		}
		got, err := s.Open(ctx, sealed, []byte("mfa_factors:1"))
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("round trip: got %q err %v", got, err)
		}
	}
}

func TestSealIsRandomised(t *testing.T) {
	s, _ := newSealer(t)
	a, _ := s.Seal(context.Background(), []byte("same"), nil)
	b, _ := s.Seal(context.Background(), []byte("same"), nil)
	if bytes.Equal(a, b) {
		t.Fatal("two seals of the same plaintext must differ")
	}
}

func TestOpenRejectsWrongAAD(t *testing.T) {
	s, _ := newSealer(t)
	sealed, _ := s.Seal(context.Background(), []byte("secret"), []byte("signing_keys:a"))
	if _, err := s.Open(context.Background(), sealed, []byte("signing_keys:b")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("want ErrDecrypt, got %v", err)
	}
}

func TestOpenRejectsWrongMasterKey(t *testing.T) {
	s1, _ := newSealer(t)
	s2, _ := newSealer(t)
	sealed, _ := s1.Seal(context.Background(), []byte("secret"), nil)
	if _, err := s2.Open(context.Background(), sealed, nil); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("want ErrDecrypt, got %v", err)
	}
}

func TestOpenRejectsEveryBitFlipAndTruncation(t *testing.T) {
	s, _ := newSealer(t)
	ctx := context.Background()
	sealed, _ := s.Seal(ctx, []byte("private key material"), []byte("aad"))

	for i := range sealed {
		tampered := bytes.Clone(sealed)
		tampered[i] ^= 0x01
		if _, err := s.Open(ctx, tampered, []byte("aad")); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("bit flip at byte %d: want ErrDecrypt, got %v", i, err)
		}
	}
	for n := range len(sealed) {
		if _, err := s.Open(ctx, sealed[:n], []byte("aad")); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("truncated to %d bytes: want ErrDecrypt, got %v", n, err)
		}
	}
}

func TestLocalKeyProviderRejectsBadKeySize(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33} {
		if _, err := NewLocalKeyProvider(make([]byte, n)); err == nil {
			t.Errorf("key size %d accepted", n)
		}
	}
}

func TestKeyIDIsStableAndDoesNotExposeKey(t *testing.T) {
	_, key := newSealer(t)
	a, _ := NewLocalKeyProvider(key)
	b, _ := NewLocalKeyProvider(key)
	if a.KeyID() != b.KeyID() {
		t.Fatal("key id must be deterministic")
	}
	sealed, _ := New(a).Seal(context.Background(), []byte("x"), nil)
	if bytes.Contains(sealed, key) || bytes.Contains(sealed, key[:8]) {
		t.Fatal("sealed value exposes master key bytes")
	}
}

func FuzzOpen(f *testing.F) {
	key := bytes.Repeat([]byte{7}, KeySize)
	kp, _ := NewLocalKeyProvider(key)
	s := New(kp)
	valid, _ := s.Seal(context.Background(), []byte("seed"), nil)
	f.Add(valid)
	f.Add([]byte{})
	f.Add([]byte{1, 255, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		pt, err := s.Open(context.Background(), data, nil)
		if err != nil && !errors.Is(err, ErrDecrypt) {
			t.Fatalf("unexpected error type: %v", err)
		}
		if err == nil && !bytes.Equal(data, valid) && len(pt) > 1<<20 {
			t.Fatal("implausible plaintext")
		}
	})
}
