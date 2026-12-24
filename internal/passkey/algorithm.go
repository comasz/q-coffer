package passkey

import "github.com/go-webauthn/webauthn/protocol/webauthncose"

// coseAlgorithm returns the COSE algorithm of a parsed credential public key, the
// way the library reports it.
func coseAlgorithm(key any) (webauthncose.COSEAlgorithmIdentifier, bool) {
	switch k := key.(type) {
	case webauthncose.AKPPublicKeyData:
		return webauthncose.COSEAlgorithmIdentifier(k.Algorithm), true
	case webauthncose.OKPPublicKeyData:
		return webauthncose.COSEAlgorithmIdentifier(k.Algorithm), true
	case webauthncose.EC2PublicKeyData:
		return webauthncose.COSEAlgorithmIdentifier(k.Algorithm), true
	case webauthncose.RSAPublicKeyData:
		return webauthncose.COSEAlgorithmIdentifier(k.Algorithm), true
	}
	return 0, false
}
