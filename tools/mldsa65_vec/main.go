// ML-DSA-65 cross-validation vector tool for xray-reality (bd b62b5 / GH #508).
// Reproduces the exact signing path of xtls/reality handshake_server_tls13.go:
//   h := hmac.New(sha512.New, authKey); h.Write(pub32); h.Write(ch); h.Write(sh)
//   sig, _ := priv.SignDeterministic(h.Sum(nil), nil)
// Modes:
//   gen                                     - print pub/digest/sig hex
//   verify <sigHexFile>                     - verify an external (Rust) sig
package main

import (
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/hmac"
	"encoding/hex"
	"fmt"
	"os"
)

func must(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func rep(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func main() {
	seed := rep(0x07, 32)
	auth := rep(0x42, 32)
	pub32 := rep(0xab, 32)
	ch := rep(0x11, 256)
	sh := rep(0x22, 90)

	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		panic(err)
	}
	h := hmac.New(sha512.New, auth)
	h.Write(pub32)
	h.Write(ch)
	h.Write(sh)
	digest := h.Sum(nil)

	switch mode := os.Args[1]; mode {
	case "gen":
		pk := priv.PublicKey()
		sig, err := priv.SignDeterministic(digest, nil)
		if err != nil {
			panic(err)
		}
		if err := mldsa.Verify(pk, digest, sig, nil); err != nil {
			panic(err)
		}
		fmt.Printf("pub=%x\ndigest=%x\nsig=%x\n", pk.Bytes(), digest, sig)
	case "verify":
		sig, err := os.ReadFile(os.Args[2])
		if err != nil {
			panic(err)
		}
		sigBytes := must(string(sig))
		pk := priv.PublicKey()
		if err := mldsa.Verify(pk, digest, sigBytes, nil); err != nil {
			fmt.Printf("VERIFY=FAIL: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("VERIFY=OK")
	default:
		panic("unknown mode")
	}
}
