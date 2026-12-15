package main

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func fixture(t *testing.T, path string, dst any) {
	t.Helper()
	if err := json.Unmarshal(must(os.ReadFile("../../fixtures/"+path)), dst); err != nil {
		t.Fatal(err)
	}
}

func TestClassical(t *testing.T) {
	for _, platform := range []string{"android", "ios"} {
		t.Run(platform, func(t *testing.T) {
			file := platform
			if platform == "ios" {
				file = "apple"
			}
			var v struct {
				ECIES struct {
					PrivateScalarHex, PrivateKeyX963, Plaintext string
					Payload                                     []byte
				}
				RSAOAEP struct {
					PrivateKeyPkcs8, PrivateKeyPkcs1, Payload []byte
					Plaintext                                 string
				}
			}
			fixture(t, "vectors/"+file+"_vectors.json", &v)
			ec := v.ECIES
			scalar := ec.PrivateScalarHex
			if platform == "ios" {
				scalar = ec.PrivateKeyX963[130:]
			}
			k := must(ecdh.P256().NewPrivateKey(must(hex.DecodeString(scalar))))
			ephemeral := ec.Payload[:65]
			z := must(k.ECDH(must(ecdh.P256().NewPublicKey(ephemeral))))
			if got := must(ecies(platform, z, ephemeral, []byte(ec.Plaintext))); !bytes.Equal(got, ec.Payload) {
				t.Fatal("ECIES did not match native ciphertext")
			}
			var priv *rsa.PrivateKey
			if platform == "ios" {
				priv = must(x509.ParsePKCS1PrivateKey(v.RSAOAEP.PrivateKeyPkcs1))
			} else {
				priv = must(x509.ParsePKCS8PrivateKey(v.RSAOAEP.PrivateKeyPkcs8)).(*rsa.PrivateKey)
			}
			opts := &rsa.OAEPOptions{Hash: crypto.SHA256}
			if platform == "android" {
				opts.MGFHash = crypto.SHA1
			}
			msg := []byte(v.RSAOAEP.Plaintext)
			spki := must(x509.MarshalPKIXPublicKey(&priv.PublicKey))
			for _, sealed := range [][]byte{v.RSAOAEP.Payload, must(seal(platform, spki, nil, msg))} {
				if !bytes.Equal(must(priv.Decrypt(nil, sealed, opts)), msg) {
					t.Fatal("RSA plaintext mismatch")
				}
			}
			if _, err := seal(platform, spki, []byte{1}, msg); err == nil {
				t.Fatal("classical recipient accepted HPKE info")
			}
		})
	}
}

func TestXWing(t *testing.T) {
	for _, sender := range []string{"apple", "go", "bouncy_castle"} {
		var v struct {
			Cases []struct{ Seed, PublicKey, Info, Plaintext, Payload string }
		}
		fixture(t, "xwing/"+sender+"_vectors.json", &v)
		if len(v.Cases) != 4 {
			t.Fatal("expected four vectors")
		}
		for _, c := range v.Cases {
			key := must(hpke.MLKEM768X25519().NewPrivateKey(must(hex.DecodeString(c.Seed))))
			info := must(hex.DecodeString(c.Info))
			msg := must(hex.DecodeString(c.Plaintext))
			spki := append(bytes.Clone(xwingPrefix), must(hex.DecodeString(c.PublicKey))...)
			for _, payload := range [][]byte{must(hex.DecodeString(c.Payload)), must(seal("ios", spki, info, msg))} {
				if !bytes.Equal(must(hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), info, payload)), msg) {
					t.Fatal("HPKE plaintext mismatch")
				}
				if _, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), append(info, 1), payload); err == nil {
					t.Fatal("wrong info was accepted")
				}
			}
			spki[18] ^= 1
			if _, err := seal("android", spki, nil, msg); err == nil {
				t.Fatal("accepted a corrupted SPKI")
			}
		}
	}
}
