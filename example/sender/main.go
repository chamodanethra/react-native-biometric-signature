// Example sender for the Expo explorer. Requires Go 1.26 or later.
// Only public keys leave the app. No network access or external modules.
package main

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha1" // Android OAEP MGF1
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
)

func main() {
	platform := flag.String("platform", "", "android or ios")
	key := flag.String("key", "", "Base64 recipient SubjectPublicKeyInfo")
	info := flag.String("info", "", "X-Wing HPKE info in hex")
	text := flag.String("text", "Hello from Go", "message")
	binary := flag.String("hex", "", "binary plaintext in hex (overrides -text)")
	flag.Parse()
	spki, err := base64.StdEncoding.Strict().DecodeString(*key)
	if err != nil || len(spki) == 0 {
		log.Fatal("provide -key with the recipient SPKI")
	}
	context, err := hex.DecodeString(*info)
	if err != nil || len(context) > 65535 {
		log.Fatal("invalid HPKE info")
	}
	message := []byte(*text)
	if *binary != "" {
		message, err = hex.DecodeString(*binary)
		if err != nil {
			log.Fatal(err)
		}
	}
	sealed, err := seal(*platform, spki, context, message)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(base64.StdEncoding.EncodeToString(sealed))
}

var xwingPrefix, _ = hex.DecodeString("308204d4300d060b2b0601040183e62d81c87a038204c100")

func seal(platform string, spki, info, msg []byte) ([]byte, error) {
	if platform != "ios" && platform != "android" {
		return nil, errors.New("specify -platform android or -platform ios")
	}
	if len(spki) == len(xwingPrefix)+1216 && bytes.HasPrefix(spki, xwingPrefix) {
		key, err := hpke.MLKEM768X25519().NewPublicKey(spki[len(xwingPrefix):])
		if err != nil {
			return nil, err
		}
		return hpke.Seal(key, hpke.HKDFSHA256(), hpke.AES256GCM(), info, msg)
	}
	if len(info) > 0 {
		return nil, errors.New("only X-Wing accepts info")
	}
	key, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, err
	}
	switch key := key.(type) {
	case *rsa.PublicKey:
		if bits := key.N.BitLen(); bits != 2048 && bits != 3072 {
			return nil, errors.New("expected RSA-2048 or RSA-3072")
		}
		mgf := crypto.SHA256
		if platform == "android" {
			mgf = crypto.SHA1
		}
		return rsa.EncryptOAEPWithOptions(rand.Reader, key, msg, &rsa.OAEPOptions{Hash: crypto.SHA256, MGFHash: mgf})
	case *ecdsa.PublicKey:
		recipient, err := key.ECDH()
		if err != nil {
			return nil, err
		}
		if recipient.Curve() != ecdh.P256() {
			return nil, errors.New("expected P-256")
		}
		ephemeral, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		z, err := ephemeral.ECDH(recipient)
		if err != nil {
			return nil, err
		}
		point := ephemeral.PublicKey().Bytes()
		return ecies(platform, z, point, msg)
	default:
		return nil, errors.New("unsupported recipient key")
	}
}

// A fresh ephemeral key is required for each message. Both variants use
// ANSI X9.63 KDF, with different shared info and IVs.
func ecies(platform string, z, point, msg []byte) ([]byte, error) {
	hash := sha256.New()
	hash.Write(z)
	hash.Write([]byte{0, 0, 0, 1})
	if platform == "ios" {
		hash.Write(point)
	}
	derived := hash.Sum(nil)
	iv := derived[16:28]
	if platform == "ios" {
		iv = make([]byte, 16)
	}
	block, err := aes.NewCipher(derived[:16])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithNonceSize(block, len(iv))
	if err != nil {
		return nil, err
	}
	return aead.Seal(point, iv, msg, nil), nil
}
