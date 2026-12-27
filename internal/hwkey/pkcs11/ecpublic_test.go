//go:build hwkey_dlopen

package pkcs11

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"encoding/hex"
	"strings"
	"testing"
)

// explicitP256 is P-256's parameters written out as OpenSSL 3 does for a group without the named-curve flag
// (`openssl ecparam -name prime256v1 -param_enc explicit -outform DER`): 250 bytes, the form libykcs11 2.2.0 to 2.3.0
// return in CKA_EC_PARAMS for a key known only from the slot's metadata. They are the published P-256 constants.
const explicitP256 = "3081f7020101302c06072a8648ce3d0101022100ffffffff00000001000000000000000000000000ffffffffffffffffffffffff305b0420ffffffff00000001000000000000000000000000fffffffffffffffffffffffc04205ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b031500c49d360886e704936a6678e1139d26b7819f7e900441046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551020101"

func TestACurveWrittenOutIsSaidAsLibykcs11sFormAndNotAsAWrongPoint(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecdhKey, _ := k.PublicKey.ECDH()
	pt := ecdhKey.Bytes()
	point, _ := asn1.Marshal(pt) // CKA_EC_POINT: a DER OCTET STRING, 67 bytes
	if len(point) != 67 {
		t.Fatalf("point %d bytes", len(point))
	}
	params, _ := hex.DecodeString(explicitP256)
	if len(params) != 250 {
		t.Fatalf("params %d bytes", len(params))
	}
	_, err := ecPublic(ckkEC, params, point)
	if err == nil || !strings.Contains(err.Error(), "libykcs11 gave the key's curve in a form port49 does not read") ||
		!strings.Contains(err.Error(), "2.3.1 or newer") || !strings.Contains(err.Error(), "in use") || strings.Contains(err.Error(), "not on the key's curve") {
		t.Fatalf("%v", err)
	}
	// The named curve, as 2.3.1 and a key made on the YubiKey give it, reads.
	named, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})
	pub, err := ecPublic(ckkEC, named, point)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := pub.(*ecdsa.PublicKey); !ok || !got.Equal(&k.PublicKey) {
		t.Errorf("read %v", pub)
	}
	// A point that is not on the named curve is still said that way.
	bad := append([]byte{}, point...)
	bad[len(bad)-1] ^= 0xff
	if _, err := ecPublic(ckkEC, named, bad); err == nil || !strings.Contains(err.Error(), "not on the key's curve") {
		t.Errorf("%v", err)
	}
}
