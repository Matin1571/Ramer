package transport

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// IKEv2 protocol constants (RFC 7296 / RFC 3948 / RFC 4303 / RFC 7383 / RFC 7427)
const (
	ikeHeaderLen = 28

	ikeExchangeSAInit        uint8 = 34
	ikeExchangeAuth          uint8 = 35
	ikeExchangeCreateChildSA uint8 = 36
	ikeExchangeInformational uint8 = 37

	ikeFlagInitiator uint8 = 0x08
	ikeFlagResponse  uint8 = 0x20

	ikePayloadNone    uint8 = 0
	ikePayloadSA      uint8 = 33
	ikePayloadKE      uint8 = 34
	ikePayloadIDi     uint8 = 35
	ikePayloadIDr     uint8 = 36
	ikePayloadCERT    uint8 = 37
	ikePayloadCERTREQ uint8 = 38
	ikePayloadAUTH    uint8 = 39
	ikePayloadNonce   uint8 = 40
	ikePayloadNotify  uint8 = 41
	ikePayloadDelete  uint8 = 42
	ikePayloadTSi     uint8 = 44
	ikePayloadTSr     uint8 = 45
	ikePayloadSK      uint8 = 46
	ikePayloadCP      uint8 = 47
	ikePayloadEAP     uint8 = 48
	ikePayloadSKF     uint8 = 53

	ikeProtoIKE uint8 = 1
	ikeProtoESP uint8 = 3

	ikeTransformEncr  uint8 = 1
	ikeTransformPRF   uint8 = 2
	ikeTransformInteg uint8 = 3
	ikeTransformDH    uint8 = 4
	ikeTransformESN   uint8 = 5

	ikeEncrAESCBC            uint16 = 12
	ikeEncrAESGCM16          uint16 = 20
	ikeEncrChaCha20Poly1305  uint16 = 28
	ikePRFHMACSHA1           uint16 = 2
	ikePRFHMACSHA256         uint16 = 5
	ikePRFHMACSHA384         uint16 = 6
	ikePRFHMACSHA512         uint16 = 7
	ikeAuthHMACSHA1_96       uint16 = 2
	ikeAuthHMACSHA256_128    uint16 = 12
	ikeAuthHMACSHA384_192    uint16 = 13
	ikeAuthHMACSHA512_256    uint16 = 14
	ikeDHMODP1024            uint16 = 2
	ikeDHMODP1536            uint16 = 5
	ikeDHMODP2048            uint16 = 14
	ikeDHMODP3072            uint16 = 15
	ikeDHMODP4096            uint16 = 16
	ikeDHECP256              uint16 = 19
	ikeDHECP384              uint16 = 20
	ikeDHECP521              uint16 = 21
	ikeDHCurve25519          uint16 = 31

	ikeNotifyNoProposalChosen       uint16 = 14
	ikeNotifyInvalidKEPayload       uint16 = 17
	ikeNotifyAuthenticationFailed   uint16 = 24
	ikeNotifySinglePairRequired     uint16 = 34
	ikeNotifyFailedCPRequired       uint16 = 37
	ikeNotifyTSUnacceptable         uint16 = 38
	ikeNotifyNoAdditionalSAs        uint16 = 35
	ikeNotifyInitialContact         uint16 = 16384
	ikeNotifyNatDetectionSourceIP   uint16 = 16388
	ikeNotifyNatDetectionDestIP     uint16 = 16389
	ikeNotifyCookie                 uint16 = 16390
	ikeNotifyMobikeSupported        uint16 = 16396
	ikeNotifyRekeySA                uint16 = 16393
	ikeNotifyFragmentationSupported uint16 = 16430
	ikeNotifySignatureHashAlgs      uint16 = 16431

	ikeAuthRSASig      uint8 = 1
	ikeAuthPSK         uint8 = 2
	ikeAuthECDSA256    uint8 = 9
	ikeAuthECDSA384    uint8 = 10
	ikeAuthECDSA521    uint8 = 11
	ikeAuthDigitalSig  uint8 = 14

	eapCodeRequest  uint8 = 1
	eapCodeResponse uint8 = 2
	eapCodeSuccess  uint8 = 3
	eapCodeFailure  uint8 = 4

	eapTypeIdentity uint8 = 1
	eapTypeNak      uint8 = 3
	eapTypeMD5      uint8 = 4
	eapTypeGTC      uint8 = 6
	eapTypeMSCHAPv2 uint8 = 26

	mschapOpChallenge uint8 = 1
	mschapOpResponse  uint8 = 2
	mschapOpSuccess   uint8 = 3
	mschapOpFailure   uint8 = 4

	cpCfgRequest uint8 = 1
	cpCfgReply   uint8 = 2

	cpAttrInternalIP4Addr    uint16 = 1
	cpAttrInternalIP4Netmask uint16 = 2
	cpAttrInternalIP4DNS     uint16 = 3
)

// RFC 3526 & RFC 2409 MODP primes
var (
	modp1024P, _ = new(big.Int).SetString(
		"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"+
			"29024E088A67CC74020BBEA63B139B22514A08798E3404DD"+
			"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"+
			"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"+
			"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381"+
			"FFFFFFFFFFFFFFFF", 16)
	modp1536P, _ = new(big.Int).SetString(
		"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"+
			"29024E088A67CC74020BBEA63B139B22514A08798E3404DD"+
			"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"+
			"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"+
			"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"+
			"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"+
			"83655D23DCA3AD961C62F356208552BB9ED529077096966D"+
			"670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF", 16)
	modp2048P, _ = new(big.Int).SetString(
		"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"+
			"29024E088A67CC74020BBEA63B139B22514A08798E3404DD"+
			"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"+
			"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"+
			"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"+
			"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"+
			"83655D23DCA3AD961C62F356208552BB9ED529077096966D"+
			"670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"+
			"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"+
			"DE2BCBF6955817183995497CEA956AE515D2261898FA0510"+
			"15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
	modp3072P, _ = new(big.Int).SetString(
		"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"+
			"29024E088A67CC74020BBEA63B139B22514A08798E3404DD"+
			"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"+
			"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"+
			"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"+
			"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"+
			"83655D23DCA3AD961C62F356208552BB9ED529077096966D"+
			"670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"+
			"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"+
			"DE2BCBF6955817183995497CEA956AE515D2261898FA0510"+
			"15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"+
			"ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"+
			"ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"+
			"F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"+
			"BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"+
			"43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF", 16)
	modp4096P, _ = new(big.Int).SetString(
		"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"+
			"29024E088A67CC74020BBEA63B139B22514A08798E3404DD"+
			"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"+
			"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"+
			"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"+
			"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"+
			"83655D23DCA3AD961C62F356208552BB9ED529077096966D"+
			"670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"+
			"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"+
			"DE2BCBF6955817183995497CEA956AE515D2261898FA0510"+
			"15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"+
			"ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"+
			"ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"+
			"F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"+
			"BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"+
			"43DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7"+
			"88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA"+
			"2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6"+
			"287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED"+
			"1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9"+
			"93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199"+
			"FFFFFFFFFFFFFFFF", 16)
)

// ---------- Pure-Go RFC 1320 MD4 & RFC 2759 MS-CHAPv2 / RFC 3079 MSK ----------

func md4Sum(data []byte) [16]byte {
	padLen := 64 - (len(data)+9)%64
	if padLen == 64 {
		padLen = 0
	}
	buf := make([]byte, len(data)+1+padLen+8)
	copy(buf, data)
	buf[len(data)] = 0x80
	binary.LittleEndian.PutUint64(buf[len(buf)-8:], uint64(len(data))*8)

	var a, b, c, d uint32 = 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476
	rotl := func(x uint32, n uint) uint32 { return (x << n) | (x >> (32 - n)) }

	var x [16]uint32
	for off := 0; off < len(buf); off += 64 {
		for i := 0; i < 16; i++ {
			x[i] = binary.LittleEndian.Uint32(buf[off+i*4:])
		}
		aa, bb, cc, dd := a, b, c, d

		// Round 1
		s1 := [4]uint{3, 7, 11, 19}
		for i := 0; i < 16; i++ {
			f := (b & c) | ((^b) & d)
			t := rotl(a+f+x[i], s1[i%4])
			a, d, c, b = d, c, b, t
		}
		// Round 2
		s2 := [4]uint{3, 5, 9, 13}
		for i := 0; i < 16; i++ {
			idx := (i%4)*4 + i/4
			g := (b & c) | (b & d) | (c & d)
			t := rotl(a+g+x[idx]+0x5a827999, s2[i%4])
			a, d, c, b = d, c, b, t
		}
		// Round 3
		idx3 := [16]int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}
		s3 := [4]uint{3, 9, 11, 15}
		for i := 0; i < 16; i++ {
			h := b ^ c ^ d
			t := rotl(a+h+x[idx3[i]]+0x6ed9eba1, s3[i%4])
			a, d, c, b = d, c, b, t
		}

		a += aa
		b += bb
		c += cc
		d += dd
	}
	var out [16]byte
	binary.LittleEndian.PutUint32(out[0:4], a)
	binary.LittleEndian.PutUint32(out[4:8], b)
	binary.LittleEndian.PutUint32(out[8:12], c)
	binary.LittleEndian.PutUint32(out[12:16], d)
	return out
}

func ntPasswordHash(password string) [16]byte {
	u16 := utf16.Encode([]rune(password))
	b := make([]byte, len(u16)*2)
	for i, w := range u16 {
		binary.LittleEndian.PutUint16(b[i*2:], w)
	}
	return md4Sum(b)
}

func mschapv2ChallengeHash(peerChallenge, authChallenge []byte, username string) [8]byte {
	// RFC 2759 §8.2: strip domain prefix if user enters DOMAIN\user
	user := username
	if idx := strings.LastIndex(user, `\`); idx >= 0 {
		user = user[idx+1:]
	}
	h := sha1.New()
	h.Write(peerChallenge[:16])
	h.Write(authChallenge[:16])
	h.Write([]byte(user))
	sum := h.Sum(nil)
	var out [8]byte
	copy(out[:], sum[:8])
	return out
}

func desKeyFrom7Bytes(in []byte) []byte {
	var k [8]byte
	k[0] = in[0] >> 1
	k[1] = ((in[0] & 0x01) << 6) | (in[1] >> 2)
	k[2] = ((in[1] & 0x03) << 5) | (in[2] >> 3)
	k[3] = ((in[2] & 0x07) << 4) | (in[3] >> 4)
	k[4] = ((in[3] & 0x0f) << 3) | (in[4] >> 5)
	k[5] = ((in[4] & 0x1f) << 2) | (in[5] >> 6)
	k[6] = ((in[5] & 0x3f) << 1) | (in[6] >> 7)
	k[7] = in[6] & 0x7f
	for i := range k {
		v := k[i] << 1
		// Set odd parity bit (LSB)
		ones := 0
		for b := 1; b < 8; b++ {
			if (v & (1 << b)) != 0 {
				ones++
			}
		}
		if ones%2 == 0 {
			v |= 1
		}
		k[i] = v
	}
	return k[:]
}

func mschapv2NtResponse(authChallenge, peerChallenge []byte, username, password string) ([24]byte, [16]byte) {
	var ntResp [24]byte
	ntHash := ntPasswordHash(password)
	chal := mschapv2ChallengeHash(peerChallenge, authChallenge, username)

	var zpHash [21]byte
	copy(zpHash[:16], ntHash[:])

	for i := 0; i < 3; i++ {
		blk, _ := des.NewCipher(desKeyFrom7Bytes(zpHash[i*7 : (i+1)*7]))
		blk.Encrypt(ntResp[i*8:(i+1)*8], chal[:])
	}
	ntHashHash := md4Sum(ntHash[:])
	return ntResp, ntHashHash
}

func mschapv2AuthenticatorResponse(ntHashHash [16]byte, ntResp [24]byte, peerChallenge, authChallenge []byte, username string) string {
	magic1 := []byte{
		0x4D, 0x61, 0x67, 0x69, 0x63, 0x20, 0x73, 0x65, 0x72, 0x76,
		0x65, 0x72, 0x20, 0x74, 0x6F, 0x20, 0x63, 0x6C, 0x69, 0x65,
		0x6E, 0x74, 0x20, 0x73, 0x69, 0x67, 0x6E, 0x69, 0x6E, 0x67,
		0x20, 0x63, 0x6F, 0x6E, 0x73, 0x74, 0x61, 0x6E, 0x74,
	}
	magic2 := []byte{
		0x50, 0x61, 0x64, 0x20, 0x74, 0x6F, 0x20, 0x6D, 0x61, 0x6B,
		0x65, 0x20, 0x69, 0x74, 0x20, 0x64, 0x6F, 0x20, 0x6D, 0x6F,
		0x72, 0x65, 0x20, 0x74, 0x68, 0x61, 0x6E, 0x20, 0x6F, 0x6E,
		0x65, 0x20, 0x69, 0x74, 0x65, 0x72, 0x61, 0x74, 0x69, 0x6F,
		0x6E,
	}
	h := sha1.New()
	h.Write(ntHashHash[:])
	h.Write(ntResp[:])
	h.Write(magic1)
	digest := h.Sum(nil)

	chal := mschapv2ChallengeHash(peerChallenge, authChallenge, username)
	h2 := sha1.New()
	h2.Write(digest)
	h2.Write(chal[:])
	h2.Write(magic2)
	return "S=" + strings.ToUpper(hex.EncodeToString(h2.Sum(nil)))
}

// RFC 3079 §3.3 + EAP-MSCHAPv2 (draft-kamath-pppext-eap-mschapv2-02) MSK derivation
// Peer/Client MSK = peer SendKey[16] | peer RecvKey[16] | zero[32] (matches wpa_supplicant eap_mschapv2_getKey & strongSwan).
func mschapv2MasterSessionKey(ntHashHash [16]byte, ntResp [24]byte) []byte {
	magicMaster := []byte("This is the MPPE Master Key")
	magicSend := []byte("On the client side, this is the send key; on the server side, it is the receive key.")
	magicRecv := []byte("On the client side, this is the receive key; on the server side, it is the send key.")
	var shsPad1 [40]byte
	var shsPad2 [40]byte
	for i := range shsPad2 {
		shsPad2[i] = 0xF2
	}

	h := sha1.New()
	h.Write(ntHashHash[:])
	h.Write(ntResp[:])
	h.Write(magicMaster)
	masterKey := h.Sum(nil)[:16]

	derive := func(label []byte) []byte {
		sh := sha1.New()
		sh.Write(masterKey)
		sh.Write(shsPad1[:])
		sh.Write(label)
		sh.Write(shsPad2[:])
		return sh.Sum(nil)[:16]
	}
	sendKey := derive(magicSend)
	recvKey := derive(magicRecv)
	msk := make([]byte, 64)
	copy(msk[0:16], sendKey)
	copy(msk[16:32], recvKey)
	return msk
}

// ---------- IKEv2 Crypto / PRF / DH Suites ----------

type ikeCipherSuite struct {
	EncrID      uint16
	EncrKeyLen  int // bytes (excluding salt)
	EncrSaltLen int // bytes (4 for AEAD, 0 for CBC)
	IsAEAD      bool
	PRFID       uint16
	PRFKeyLen   int
	IntegID     uint16
	IntegKeyLen int
	IntegICVLen int
	DHGroup     uint16
}

func ikeNewHashFunc(prfID uint16) func() hash.Hash {
	switch prfID {
	case ikePRFHMACSHA384:
		return sha512.New384
	case ikePRFHMACSHA512:
		return sha512.New
	case ikePRFHMACSHA1:
		return sha1.New
	default:
		return sha256.New
	}
}

func ikePRF(prfID uint16, key, data []byte) []byte {
	mac := hmac.New(ikeNewHashFunc(prfID), key)
	mac.Write(data)
	return mac.Sum(nil)
}

func ikePRFPlus(prfID uint16, key, seed []byte, outLen int) []byte {
	out := make([]byte, 0, outLen+64)
	var prev []byte
	counter := byte(1)
	for len(out) < outLen {
		mac := hmac.New(ikeNewHashFunc(prfID), key)
		mac.Write(prev)
		mac.Write(seed)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
		counter++
	}
	return out[:outLen]
}

func ikeIntegHashFunc(integID uint16) (func() hash.Hash, int, int) {
	switch integID {
	case ikeAuthHMACSHA256_128:
		return sha256.New, 32, 16
	case ikeAuthHMACSHA384_192:
		return sha512.New384, 48, 24
	case ikeAuthHMACSHA512_256:
		return sha512.New, 64, 32
	case ikeAuthHMACSHA1_96:
		return sha1.New, 20, 12
	default:
		return nil, 0, 0
	}
}

type ikeDHKeyPair struct {
	Group  uint16
	Pub    []byte
	Secret func(peerPub []byte) ([]byte, error)
}

func generateIKEDHKeyPair(group uint16) (*ikeDHKeyPair, error) {
	switch group {
	case ikeDHCurve25519:
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return &ikeDHKeyPair{
			Group: group,
			Pub:   priv.PublicKey().Bytes(),
			Secret: func(peerPub []byte) ([]byte, error) {
				pk, err := ecdh.X25519().NewPublicKey(peerPub)
				if err != nil {
					return nil, err
				}
				return priv.ECDH(pk)
			},
		}, nil

	case ikeDHECP256, ikeDHECP384, ikeDHECP521:
		var curve ecdh.Curve
		var coordLen int
		switch group {
		case ikeDHECP256:
			curve, coordLen = ecdh.P256(), 32
		case ikeDHECP384:
			curve, coordLen = ecdh.P384(), 48
		default:
			curve, coordLen = ecdh.P521(), 66
		}
		priv, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		rawPub := priv.PublicKey().Bytes() // 0x04 || X || Y
		if len(rawPub) != 1+2*coordLen {
			return nil, errors.New("unexpected ecdh pub length")
		}
		return &ikeDHKeyPair{
			Group: group,
			Pub:   append([]byte(nil), rawPub[1:]...), // IKEv2 encodes X || Y without 0x04
			Secret: func(peerPub []byte) ([]byte, error) {
				if len(peerPub) != 2*coordLen {
					return nil, fmt.Errorf("invalid ecp peer length %d (want %d)", len(peerPub), 2*coordLen)
				}
				full := make([]byte, 1+len(peerPub))
				full[0] = 0x04
				copy(full[1:], peerPub)
				pk, err := curve.NewPublicKey(full)
				if err != nil {
					return nil, err
				}
				return priv.ECDH(pk) // RFC 5903: padded x-coordinate
			},
		}, nil

	case ikeDHMODP1024, ikeDHMODP1536, ikeDHMODP2048, ikeDHMODP3072, ikeDHMODP4096:
		var prime *big.Int
		switch group {
		case ikeDHMODP1024:
			prime = modp1024P
		case ikeDHMODP1536:
			prime = modp1536P
		case ikeDHMODP2048:
			prime = modp2048P
		case ikeDHMODP3072:
			prime = modp3072P
		default:
			prime = modp4096P
		}
		byteLen := (prime.BitLen() + 7) / 8
		privBytes := make([]byte, 32)
		if _, err := rand.Read(privBytes); err != nil {
			return nil, err
		}
		privInt := new(big.Int).SetBytes(privBytes)
		if privInt.Sign() == 0 {
			privInt.SetInt64(2)
		}
		g := big.NewInt(2)
		pubInt := new(big.Int).Exp(g, privInt, prime)
		pub := make([]byte, byteLen)
		pubInt.FillBytes(pub)
		return &ikeDHKeyPair{
			Group: group,
			Pub:   pub,
			Secret: func(peerPub []byte) ([]byte, error) {
				if len(peerPub) == 0 {
					return nil, errors.New("empty modp peer public key")
				}
				peerInt := new(big.Int).SetBytes(peerPub)
				if peerInt.Cmp(big.NewInt(1)) <= 0 || peerInt.Cmp(new(big.Int).Sub(prime, big.NewInt(1))) >= 0 {
					return nil, errors.New("invalid modp peer public value")
				}
				shared := new(big.Int).Exp(peerInt, privInt, prime)
				out := make([]byte, byteLen)
				shared.FillBytes(out)
				return out, nil
			},
		}, nil

	default:
		return nil, fmt.Errorf("unsupported DH group %d", group)
	}
}

// ---------- Wire Payload Marshaling / Parsing ----------

type ikePayload struct {
	Type     uint8
	Critical bool
	Body     []byte
}

func marshalIKEPayloads(payloads []ikePayload) (uint8, []byte) {
	if len(payloads) == 0 {
		return ikePayloadNone, nil
	}
	var buf bytes.Buffer
	for i, p := range payloads {
		next := ikePayloadNone
		if i+1 < len(payloads) {
			next = payloads[i+1].Type
		}
		var flags uint8
		if p.Critical {
			flags = 0x80
		}
		var hdr [4]byte
		hdr[0] = next
		hdr[1] = flags
		binary.BigEndian.PutUint16(hdr[2:4], uint16(4+len(p.Body)))
		buf.Write(hdr[:])
		buf.Write(p.Body)
	}
	return payloads[0].Type, buf.Bytes()
}

func parseIKEPayloads(firstType uint8, data []byte) ([]ikePayload, error) {
	var out []ikePayload
	curType := firstType
	off := 0
	for curType != ikePayloadNone {
		if off+4 > len(data) {
			return nil, errors.New("truncated ike payload header")
		}
		nextType := data[off]
		flags := data[off+1]
		pLen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
		if pLen < 4 || off+pLen > len(data) {
			return nil, fmt.Errorf("invalid ike payload length %d", pLen)
		}
		body := append([]byte(nil), data[off+4:off+pLen]...)
		out = append(out, ikePayload{
			Type:     curType,
			Critical: (flags & 0x80) != 0,
			Body:     body,
		})
		off += pLen
		curType = nextType
	}
	return out, nil
}

func buildIKEHeader(spiI, spiR [8]byte, nextPayload, exchange, flags uint8, msgID uint32, bodyLen int) []byte {
	hdr := make([]byte, ikeHeaderLen)
	copy(hdr[0:8], spiI[:])
	copy(hdr[8:16], spiR[:])
	hdr[16] = nextPayload
	hdr[17] = 0x20 // IKEv2 2.0
	hdr[18] = exchange
	hdr[19] = flags
	binary.BigEndian.PutUint32(hdr[20:24], msgID)
	binary.BigEndian.PutUint32(hdr[24:28], uint32(ikeHeaderLen+bodyLen))
	return hdr
}

type ikeTransform struct {
	Type    uint8
	ID      uint16
	KeyBits uint16 // 0 means omit KeyLength attribute
}

type ikeProposalSpec struct {
	Num        uint8
	ProtoID    uint8
	SPI        []byte
	Transforms []ikeTransform
}

func marshalSAPayload(proposals []ikeProposalSpec) []byte {
	var out bytes.Buffer
	for pIdx, prop := range proposals {
		var pBuf bytes.Buffer
		for tIdx, tr := range prop.Transforms {
			var tBody bytes.Buffer
			if tr.KeyBits > 0 {
				tBody.Write([]byte{0x80, 0x0E}) // TV Attribute: Key Length (14)
				var kb [2]byte
				binary.BigEndian.PutUint16(kb[:], tr.KeyBits)
				tBody.Write(kb[:])
			}
			tLast := byte(3)
			if tIdx == len(prop.Transforms)-1 {
				tLast = 0
			}
			var tHdr [8]byte
			tHdr[0] = tLast
			tHdr[1] = 0
			binary.BigEndian.PutUint16(tHdr[2:4], uint16(8+tBody.Len()))
			tHdr[4] = tr.Type
			tHdr[5] = 0
			binary.BigEndian.PutUint16(tHdr[6:8], tr.ID)
			pBuf.Write(tHdr[:])
			pBuf.Write(tBody.Bytes())
		}
		pLast := byte(2)
		if pIdx == len(proposals)-1 {
			pLast = 0
		}
		var pHdr [8]byte
		pHdr[0] = pLast
		pHdr[1] = 0
		binary.BigEndian.PutUint16(pHdr[2:4], uint16(8+len(prop.SPI)+pBuf.Len()))
		pHdr[4] = prop.Num
		pHdr[5] = prop.ProtoID
		pHdr[6] = byte(len(prop.SPI))
		pHdr[7] = byte(len(prop.Transforms))
		out.Write(pHdr[:])
		out.Write(prop.SPI)
		out.Write(pBuf.Bytes())
	}
	return out.Bytes()
}

func parseSAPayload(body []byte) ([]ikeProposalSpec, error) {
	var out []ikeProposalSpec
	off := 0
	for off < len(body) {
		if off+8 > len(body) {
			return nil, errors.New("truncated SA proposal")
		}
		lastSub := body[off]
		pLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		if pLen < 8 || off+pLen > len(body) {
			return nil, errors.New("invalid SA proposal len")
		}
		pNum := body[off+4]
		protoID := body[off+5]
		spiSize := int(body[off+6])
		numTrans := int(body[off+7])
		tOff := off + 8 + spiSize
		if tOff > off+pLen {
			return nil, errors.New("invalid SA proposal SPI size")
		}
		spi := append([]byte(nil), body[off+8:tOff]...)
		var transforms []ikeTransform
		for i := 0; i < numTrans && tOff < off+pLen; i++ {
			if tOff+8 > off+pLen {
				return nil, errors.New("truncated transform")
			}
			tLen := int(binary.BigEndian.Uint16(body[tOff+2 : tOff+4]))
			if tLen < 8 || tOff+tLen > off+pLen {
				return nil, errors.New("invalid transform len")
			}
			tr := ikeTransform{
				Type: body[tOff+4],
				ID:   binary.BigEndian.Uint16(body[tOff+6 : tOff+8]),
			}
			aOff := tOff + 8
			for aOff+2 <= tOff+tLen {
				rawType := binary.BigEndian.Uint16(body[aOff : aOff+2])
				if rawType&0x8000 != 0 {
					if aOff+4 > tOff+tLen {
						break
					}
					if (rawType & 0x7FFF) == 14 {
						tr.KeyBits = binary.BigEndian.Uint16(body[aOff+2 : aOff+4])
					}
					aOff += 4
				} else {
					if aOff+4 > tOff+tLen {
						break
					}
					aLen := int(binary.BigEndian.Uint16(body[aOff+2 : aOff+4]))
					aOff += 4 + aLen
				}
			}
			transforms = append(transforms, tr)
			tOff += tLen
		}
		out = append(out, ikeProposalSpec{
			Num:        pNum,
			ProtoID:    protoID,
			SPI:        spi,
			Transforms: transforms,
		})
		off += pLen
		if lastSub == 0 {
			break
		}
	}
	return out, nil
}

func buildIKEInitProposals() []ikeProposalSpec {
	prfs := []ikeTransform{
		{Type: ikeTransformPRF, ID: ikePRFHMACSHA256},
		{Type: ikeTransformPRF, ID: ikePRFHMACSHA384},
		{Type: ikeTransformPRF, ID: ikePRFHMACSHA512},
		{Type: ikeTransformPRF, ID: ikePRFHMACSHA1},
	}
	dhs := []ikeTransform{
		{Type: ikeTransformDH, ID: ikeDHCurve25519},
		{Type: ikeTransformDH, ID: ikeDHECP256},
		{Type: ikeTransformDH, ID: ikeDHECP384},
		{Type: ikeTransformDH, ID: ikeDHMODP2048},
		{Type: ikeTransformDH, ID: ikeDHMODP3072},
		{Type: ikeTransformDH, ID: ikeDHMODP4096},
		{Type: ikeTransformDH, ID: ikeDHMODP1536},
		{Type: ikeTransformDH, ID: ikeDHMODP1024},
	}
	integs := []ikeTransform{
		{Type: ikeTransformInteg, ID: ikeAuthHMACSHA256_128},
		{Type: ikeTransformInteg, ID: ikeAuthHMACSHA384_192},
		{Type: ikeTransformInteg, ID: ikeAuthHMACSHA512_256},
		{Type: ikeTransformInteg, ID: ikeAuthHMACSHA1_96},
	}

	p1 := ikeProposalSpec{Num: 1, ProtoID: ikeProtoIKE}
	p1.Transforms = append(p1.Transforms,
		ikeTransform{Type: ikeTransformEncr, ID: ikeEncrAESGCM16, KeyBits: 256},
		ikeTransform{Type: ikeTransformEncr, ID: ikeEncrAESGCM16, KeyBits: 128},
		ikeTransform{Type: ikeTransformEncr, ID: ikeEncrChaCha20Poly1305},
	)
	p1.Transforms = append(p1.Transforms, prfs...)
	p1.Transforms = append(p1.Transforms, dhs...)

	p2 := ikeProposalSpec{Num: 2, ProtoID: ikeProtoIKE}
	p2.Transforms = append(p2.Transforms,
		ikeTransform{Type: ikeTransformEncr, ID: ikeEncrAESCBC, KeyBits: 256},
		ikeTransform{Type: ikeTransformEncr, ID: ikeEncrAESCBC, KeyBits: 128},
	)
	p2.Transforms = append(p2.Transforms, prfs...)
	p2.Transforms = append(p2.Transforms, integs...)
	p2.Transforms = append(p2.Transforms, dhs...)
	return []ikeProposalSpec{p1, p2}
}

func buildESPChildProposals(localSPI [4]byte) []ikeProposalSpec {
	p1 := ikeProposalSpec{
		Num:     1,
		ProtoID: ikeProtoESP,
		SPI:     append([]byte(nil), localSPI[:]...),
		Transforms: []ikeTransform{
			{Type: ikeTransformEncr, ID: ikeEncrAESGCM16, KeyBits: 256},
			{Type: ikeTransformEncr, ID: ikeEncrAESGCM16, KeyBits: 128},
			{Type: ikeTransformEncr, ID: ikeEncrChaCha20Poly1305},
			{Type: ikeTransformESN, ID: 0},
		},
	}
	p2 := ikeProposalSpec{
		Num:     2,
		ProtoID: ikeProtoESP,
		SPI:     append([]byte(nil), localSPI[:]...),
		Transforms: []ikeTransform{
			{Type: ikeTransformEncr, ID: ikeEncrAESCBC, KeyBits: 256},
			{Type: ikeTransformEncr, ID: ikeEncrAESCBC, KeyBits: 128},
			{Type: ikeTransformInteg, ID: ikeAuthHMACSHA256_128},
			{Type: ikeTransformInteg, ID: ikeAuthHMACSHA384_192},
			{Type: ikeTransformInteg, ID: ikeAuthHMACSHA512_256},
			{Type: ikeTransformInteg, ID: ikeAuthHMACSHA1_96},
			{Type: ikeTransformESN, ID: 0},
		},
	}
	return []ikeProposalSpec{p1, p2}
}

func buildKEPayload(group uint16, pub []byte) []byte {
	b := make([]byte, 4+len(pub))
	binary.BigEndian.PutUint16(b[0:2], group)
	copy(b[4:], pub)
	return b
}

func buildNotifyPayload(protoID uint8, spi []byte, nType uint16, nData []byte) []byte {
	b := make([]byte, 4+len(spi)+len(nData))
	b[0] = protoID
	b[1] = byte(len(spi))
	binary.BigEndian.PutUint16(b[2:4], nType)
	copy(b[4:], spi)
	copy(b[4+len(spi):], nData)
	return b
}

func buildIDBody(idStr string, forceIPv4 bool) []byte {
	s := strings.TrimSpace(idStr)
	if forceIPv4 {
		if ip := net.ParseIP(s); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				b := make([]byte, 4+4)
				b[0] = 1 // ID_IPV4_ADDR
				copy(b[4:], ip4)
				return b
			}
		}
	}
	var idType uint8 = 2 // ID_FQDN
	if strings.Contains(s, "@") {
		idType = 3 // ID_RFC822_ADDR
	} else if ip := net.ParseIP(s); ip != nil && ip.To4() != nil {
		idType = 1 // ID_IPV4_ADDR
		b := make([]byte, 8)
		b[0] = idType
		copy(b[4:], ip.To4())
		return b
	}
	b := make([]byte, 4+len(s))
	b[0] = idType
	copy(b[4:], s)
	return b
}

func buildTSAllIPv4Payload() []byte {
	// Traffic Selector: 1 TS (IPv4 0.0.0.0 - 255.255.255.255, all protos, ports 0-65535)
	b := make([]byte, 4+16)
	b[0] = 1 // Number of TSs
	// TS entry
	b[4] = 7 // TS_IPV4_ADDR_RANGE
	b[5] = 0 // Protocol ID = any
	binary.BigEndian.PutUint16(b[6:8], 16)
	binary.BigEndian.PutUint16(b[8:10], 0)
	binary.BigEndian.PutUint16(b[10:12], 65535)
	copy(b[12:16], []byte{0, 0, 0, 0})
	copy(b[16:20], []byte{255, 255, 255, 255})
	return b
}

func buildCPRequestPayload() []byte {
	// CFG_REQUEST requesting INTERNAL_IP4_ADDRESS (1), INTERNAL_IP4_NETMASK (2), INTERNAL_IP4_DNS (3)
	b := make([]byte, 4+12)
	b[0] = cpCfgRequest
	binary.BigEndian.PutUint16(b[4:6], cpAttrInternalIP4Addr)
	binary.BigEndian.PutUint16(b[8:10], cpAttrInternalIP4Netmask)
	binary.BigEndian.PutUint16(b[12:14], cpAttrInternalIP4DNS)
	return b
}

func parseCPReply(body []byte) (assignedIP netip.Addr, dnsServers []netip.Addr) {
	if len(body) < 4 || body[0] != cpCfgReply {
		return netip.Addr{}, nil
	}
	off := 4
	for off+4 <= len(body) {
		aType := binary.BigEndian.Uint16(body[off : off+2]) & 0x7FFF
		aLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if off+aLen > len(body) {
			break
		}
		val := body[off : off+aLen]
		if aType == cpAttrInternalIP4Addr && len(val) == 4 {
			if addr, ok := netip.AddrFromSlice(val); ok {
				assignedIP = addr
			}
		} else if aType == cpAttrInternalIP4DNS && len(val) == 4 {
			if addr, ok := netip.AddrFromSlice(val); ok && !addr.IsUnspecified() {
				dnsServers = append(dnsServers, addr)
			}
		}
		off += aLen
	}
	return assignedIP, dnsServers
}

func natDetectionHash(spiI, spiR [8]byte, ip net.IP, port uint16) []byte {
	ipBytes := ip.To4()
	if ipBytes == nil {
		ipBytes = ip.To16()
	}
	h := sha1.New()
	h.Write(spiI[:])
	h.Write(spiR[:])
	h.Write(ipBytes)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	h.Write(p[:])
	return h.Sum(nil)
}

// ---------- Encrypted SK / SKF Payload Encryption & Decryption ----------

type ikeSAKeys struct {
	Suite    ikeCipherSuite
	HdrSPIi  [8]byte
	HdrSPIr  [8]byte
	InitFlag uint8
	SKd      []byte
	SKai     []byte
	SKar     []byte
	SKei     []byte
	SKer     []byte
	SKpi     []byte
	SKpr     []byte
}

func deriveIKESAKeys(suite ikeCipherSuite, spiI, spiR [8]byte, ni, nr, sharedDH []byte) (*ikeSAKeys, error) {
	var nonceCat bytes.Buffer
	nonceCat.Write(ni)
	nonceCat.Write(nr)
	skeyseed := ikePRF(suite.PRFID, nonceCat.Bytes(), sharedDH)

	var seed bytes.Buffer
	seed.Write(ni)
	seed.Write(nr)
	seed.Write(spiI[:])
	seed.Write(spiR[:])

	encLen := suite.EncrKeyLen + suite.EncrSaltLen
	totalLen := suite.PRFKeyLen + 2*suite.IntegKeyLen + 2*encLen + 2*suite.PRFKeyLen
	mat := ikePRFPlus(suite.PRFID, skeyseed, seed.Bytes(), totalLen)

	off := 0
	nextSlice := func(n int) []byte {
		if n <= 0 {
			return nil
		}
		s := append([]byte(nil), mat[off:off+n]...)
		off += n
		return s
	}
	return &ikeSAKeys{
		Suite:    suite,
		HdrSPIi:  spiI,
		HdrSPIr:  spiR,
		InitFlag: ikeFlagInitiator,
		SKd:      nextSlice(suite.PRFKeyLen),
		SKai:     nextSlice(suite.IntegKeyLen),
		SKar:     nextSlice(suite.IntegKeyLen),
		SKei:     nextSlice(encLen),
		SKer:     nextSlice(encLen),
		SKpi:     nextSlice(suite.PRFKeyLen),
		SKpr:     nextSlice(suite.PRFKeyLen),
	}, nil
}

// deriveRekeyedIKESAKeys derives replacement IKE_SA keys per RFC 7296 §2.18.
// When peerInitiated is true, the server initiated CREATE_CHILD_SA, so its send keys are (ai,ei) -> stored in SKar/SKer.
func deriveRekeyedIKESAKeys(oldKeys *ikeSAKeys, newSuite ikeCipherSuite, newSpiI, newSpiR [8]byte, ni, nr, sharedDH []byte, peerInitiated bool) (*ikeSAKeys, error) {
	if oldKeys == nil || len(oldKeys.SKd) == 0 {
		return nil, errors.New("missing old SK_d for IKE_SA rekey")
	}
	var skSeedInput bytes.Buffer
	if len(sharedDH) > 0 {
		skSeedInput.Write(sharedDH)
	}
	skSeedInput.Write(ni)
	skSeedInput.Write(nr)
	skeyseed := ikePRF(oldKeys.Suite.PRFID, oldKeys.SKd, skSeedInput.Bytes())

	var seed bytes.Buffer
	seed.Write(ni)
	seed.Write(nr)
	seed.Write(newSpiI[:])
	seed.Write(newSpiR[:])

	encLen := newSuite.EncrKeyLen + newSuite.EncrSaltLen
	totalLen := newSuite.PRFKeyLen + 2*newSuite.IntegKeyLen + 2*encLen + 2*newSuite.PRFKeyLen
	mat := ikePRFPlus(newSuite.PRFID, skeyseed, seed.Bytes(), totalLen)

	off := 0
	nextSlice := func(n int) []byte {
		if n <= 0 {
			return nil
		}
		s := append([]byte(nil), mat[off:off+n]...)
		off += n
		return s
	}
	skd := nextSlice(newSuite.PRFKeyLen)
	skai := nextSlice(newSuite.IntegKeyLen)
	skar := nextSlice(newSuite.IntegKeyLen)
	skei := nextSlice(encLen)
	sker := nextSlice(encLen)
	skpi := nextSlice(newSuite.PRFKeyLen)
	skpr := nextSlice(newSuite.PRFKeyLen)

	out := &ikeSAKeys{
		Suite:    newSuite,
		HdrSPIi:  newSpiI,
		HdrSPIr:  newSpiR,
		InitFlag: ikeFlagInitiator,
		SKd:      skd,
	}
	if peerInitiated {
		// Server initiated CREATE_CHILD_SA: InitFlag=0 when client sends; swap i/r material so SKei/SKai remain client send keys
		out.InitFlag = 0
		out.SKai = skar
		out.SKar = skai
		out.SKei = sker
		out.SKer = skei
		out.SKpi = skpr
		out.SKpr = skpi
	} else {
		out.SKai = skai
		out.SKar = skar
		out.SKei = skei
		out.SKer = sker
		out.SKpi = skpi
		out.SKpr = skpr
	}
	return out, nil
}

func newIKEAEAD(encrID uint16, keyMat []byte) (cipher.AEAD, []byte, error) {
	saltOff := len(keyMat) - 4
	if saltOff <= 0 {
		return nil, nil, errors.New("invalid AEAD key material length")
	}
	key := keyMat[:saltOff]
	salt := keyMat[saltOff:]
	if encrID == ikeEncrChaCha20Poly1305 {
		aead, err := chacha20poly1305.New(key)
		return aead, salt, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCMWithNonceSize(blk, 12)
	return aead, salt, err
}

func encryptIKEPlainChunk(keys *ikeSAKeys, spiI, spiR [8]byte, exchange, flags uint8, msgID uint32, isFrag bool, fragNum, totalFrags uint16, firstInner uint8, plainChunk []byte) ([]byte, error) {
	outerType := ikePayloadSK
	hdrLen := 4
	if isFrag {
		outerType = ikePayloadSKF
		hdrLen = 8
	}

	if keys.Suite.IsAEAD {
		aead, salt, err := newIKEAEAD(keys.Suite.EncrID, keys.SKei)
		if err != nil {
			return nil, err
		}
		iv := make([]byte, 8)
		if _, err := rand.Read(iv); err != nil {
			return nil, err
		}
		nonce := make([]byte, 12)
		copy(nonce[0:4], salt)
		copy(nonce[4:12], iv)

		// Minimal 1-byte pad length = 0
		plain := make([]byte, len(plainChunk)+1)
		copy(plain, plainChunk)
		plain[len(plain)-1] = 0

		skBodyLen := len(iv) + len(plain) + aead.Overhead()
		skHdr := make([]byte, hdrLen)
		skHdr[0] = firstInner
		binary.BigEndian.PutUint16(skHdr[2:4], uint16(hdrLen+skBodyLen))
		if isFrag {
			binary.BigEndian.PutUint16(skHdr[4:6], fragNum)
			binary.BigEndian.PutUint16(skHdr[6:8], totalFrags)
		}

		ikeHdr := buildIKEHeader(spiI, spiR, outerType, exchange, flags, msgID, hdrLen+skBodyLen)
		aad := make([]byte, len(ikeHdr)+hdrLen)
		copy(aad, ikeHdr)
		copy(aad[len(ikeHdr):], skHdr)
		ct := aead.Seal(nil, nonce, plain, aad)

		out := make([]byte, len(aad)+len(iv)+len(ct))
		copy(out, aad)
		copy(out[len(aad):], iv)
		copy(out[len(aad)+len(iv):], ct)
		return out, nil
	}

	// CBC + HMAC
	blk, err := aes.NewCipher(keys.SKei)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	rem := (len(plainChunk) + 1) % aes.BlockSize
	padLen := 0
	if rem != 0 {
		padLen = aes.BlockSize - rem
	}
	plain := make([]byte, len(plainChunk)+padLen+1)
	copy(plain, plainChunk)
	plain[len(plain)-1] = byte(padLen)

	ct := make([]byte, len(plain))
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(ct, plain)

	icvLen := keys.Suite.IntegICVLen
	skBodyLen := len(iv) + len(ct) + icvLen
	skHdr := make([]byte, hdrLen)
	skHdr[0] = firstInner
	binary.BigEndian.PutUint16(skHdr[2:4], uint16(hdrLen+skBodyLen))
	if isFrag {
		binary.BigEndian.PutUint16(skHdr[4:6], fragNum)
		binary.BigEndian.PutUint16(skHdr[6:8], totalFrags)
	}
	ikeHdr := buildIKEHeader(spiI, spiR, outerType, exchange, flags, msgID, hdrLen+skBodyLen)

	authHashFn, _, _ := ikeIntegHashFunc(keys.Suite.IntegID)
	mac := hmac.New(authHashFn, keys.SKai)
	mac.Write(ikeHdr)
	mac.Write(skHdr)
	mac.Write(iv)
	mac.Write(ct)
	icv := mac.Sum(nil)[:icvLen]

	out := make([]byte, 0, len(ikeHdr)+hdrLen+skBodyLen)
	out = append(out, ikeHdr...)
	out = append(out, skHdr...)
	out = append(out, iv...)
	out = append(out, ct...)
	out = append(out, icv...)
	return out, nil
}

func encryptIKEMessage(keys *ikeSAKeys, spiI, spiR [8]byte, exchange, flags uint8, msgID uint32, innerPayloads []ikePayload) ([]byte, error) {
	firstInner, innerBytes := marshalIKEPayloads(innerPayloads)
	return encryptIKEPlainChunk(keys, spiI, spiR, exchange, flags, msgID, false, 0, 0, firstInner, innerBytes)
}

func encryptIKEMessageMaybeFragmented(keys *ikeSAKeys, spiI, spiR [8]byte, exchange, flags uint8, msgID uint32, innerPayloads []ikePayload, maxOuterLen int, allowFrag bool) ([][]byte, error) {
	firstInner, innerBytes := marshalIKEPayloads(innerPayloads)
	single, err := encryptIKEPlainChunk(keys, spiI, spiR, exchange, flags, msgID, false, 0, 0, firstInner, innerBytes)
	if err != nil {
		return nil, err
	}
	if !allowFrag || maxOuterLen <= 0 || len(single) <= maxOuterLen || len(innerBytes) == 0 {
		return [][]byte{single}, nil
	}

	// RFC 7383 SKF fragmentation: reserve IKEHdr(28) + SKFHdr(8) + IV(8/16) + Pad(1..16) + ICV(16..32) + NAT-T(4)
	overhead := ikeHeaderLen + 8 + 4
	if keys.Suite.IsAEAD {
		overhead += 8 + 1 + 16
	} else {
		overhead += aes.BlockSize + aes.BlockSize + keys.Suite.IntegICVLen
	}
	maxPlain := maxOuterLen - overhead
	if maxPlain < 256 {
		maxPlain = 256
	}

	totalFrags := (len(innerBytes) + maxPlain - 1) / maxPlain
	if totalFrags <= 1 || totalFrags > 65535 {
		return [][]byte{single}, nil
	}

	pkts := make([][]byte, 0, totalFrags)
	for i := 0; i < totalFrags; i++ {
		start := i * maxPlain
		end := start + maxPlain
		if end > len(innerBytes) {
			end = len(innerBytes)
		}
		fragNext := uint8(ikePayloadNone)
		if i == 0 {
			fragNext = firstInner
		}
		pkt, fErr := encryptIKEPlainChunk(keys, spiI, spiR, exchange, flags, msgID, true, uint16(i+1), uint16(totalFrags), fragNext, innerBytes[start:end])
		if fErr != nil {
			return nil, fErr
		}
		pkts = append(pkts, pkt)
	}
	return pkts, nil
}

type ikeDecryptedPacket struct {
	Header         []byte
	ExchangeType   uint8
	Flags          uint8
	MsgID          uint32
	IsFragment     bool
	FragNum        uint16
	TotalFrags     uint16
	FirstInnerType uint8
	PlainBytes     []byte
}

func decryptIKEMessage(keys *ikeSAKeys, rawMsg []byte, fromResponder bool) (*ikeDecryptedPacket, error) {
	if len(rawMsg) < ikeHeaderLen+4 {
		return nil, errors.New("short encrypted ike message")
	}
	ikeHdr := rawMsg[:ikeHeaderLen]
	nextPayload := ikeHdr[16]
	exchangeType := ikeHdr[18]
	flags := ikeHdr[19]
	msgID := binary.BigEndian.Uint32(ikeHdr[20:24])
	totalLen := int(binary.BigEndian.Uint32(ikeHdr[24:28]))
	if totalLen > len(rawMsg) || totalLen < ikeHeaderLen+4 {
		return nil, errors.New("invalid ike message length")
	}
	rawMsg = rawMsg[:totalLen]

	if nextPayload != ikePayloadSK && nextPayload != ikePayloadSKF {
		return nil, fmt.Errorf("unexpected non-encrypted payload type %d", nextPayload)
	}
	isFrag := nextPayload == ikePayloadSKF
	off := ikeHeaderLen
	firstInnerType := rawMsg[off]
	pLen := int(binary.BigEndian.Uint16(rawMsg[off+2 : off+4]))
	if off+pLen > len(rawMsg) || pLen < 4 {
		return nil, errors.New("invalid SK/SKF length")
	}
	aadLen := off + 4
	var fragNum, totalFrags uint16
	encStart := off + 4
	if isFrag {
		if pLen < 8 {
			return nil, errors.New("truncated SKF header")
		}
		fragNum = binary.BigEndian.Uint16(rawMsg[off+4 : off+6])
		totalFrags = binary.BigEndian.Uint16(rawMsg[off+6 : off+8])
		aadLen = off + 8
		encStart = off + 8
	}

	encKey := keys.SKer
	authKey := keys.SKar
	if !fromResponder {
		encKey = keys.SKei
		authKey = keys.SKai
	}

	encPart := rawMsg[encStart : off+pLen]
	var plain []byte
	if keys.Suite.IsAEAD {
		aead, salt, err := newIKEAEAD(keys.Suite.EncrID, encKey)
		if err != nil {
			return nil, err
		}
		if len(encPart) < 8+aead.Overhead()+1 {
			return nil, errors.New("short AEAD SK payload")
		}
		nonce := make([]byte, 12)
		copy(nonce[0:4], salt)
		copy(nonce[4:12], encPart[:8])
		aad := rawMsg[:aadLen]
		decrypted, err := aead.Open(nil, nonce, encPart[8:], aad)
		if err != nil {
			return nil, fmt.Errorf("ike AEAD verify failed: %w", err)
		}
		plain = decrypted
	} else {
		icvLen := keys.Suite.IntegICVLen
		if len(encPart) < aes.BlockSize+aes.BlockSize+icvLen {
			return nil, errors.New("short CBC SK payload")
		}
		authHashFn, _, _ := ikeIntegHashFunc(keys.Suite.IntegID)
		mac := hmac.New(authHashFn, authKey)
		mac.Write(rawMsg[:off+pLen-icvLen])
		expectedICV := mac.Sum(nil)[:icvLen]
		gotICV := rawMsg[off+pLen-icvLen : off+pLen]
		if !hmac.Equal(expectedICV, gotICV) {
			return nil, errors.New("ike HMAC verify failed")
		}
		iv := encPart[:aes.BlockSize]
		ct := encPart[aes.BlockSize : len(encPart)-icvLen]
		if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
			return nil, errors.New("invalid CBC ciphertext length")
		}
		blk, err := aes.NewCipher(encKey)
		if err != nil {
			return nil, err
		}
		plain = make([]byte, len(ct))
		cipher.NewCBCDecrypter(blk, iv).CryptBlocks(plain, ct)
	}

	if len(plain) < 1 {
		return nil, errors.New("empty SK plaintext")
	}
	padLen := int(plain[len(plain)-1])
	if padLen+1 > len(plain) {
		return nil, errors.New("invalid SK pad length")
	}
	unpadded := plain[:len(plain)-1-padLen]

	return &ikeDecryptedPacket{
		Header:         append([]byte(nil), ikeHdr...),
		ExchangeType:   exchangeType,
		Flags:          flags,
		MsgID:          msgID,
		IsFragment:     isFrag,
		FragNum:        fragNum,
		TotalFrags:     totalFrags,
		FirstInnerType: firstInnerType,
		PlainBytes:     unpadded,
	}, nil
}

// ---------- Responder Signature Verification, System Auto-CA & CERTREQ (RFC 7296 / RFC 7427) ----------

var (
	ikev2RootsOnce   sync.Once
	ikev2SystemPool  *x509.CertPool
	ikev2SystemHashes [][]byte
)

func loadIkev2SystemRoots() (*x509.CertPool, [][]byte) {
	ikev2RootsOnce.Do(func() {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		seenHash := make(map[string]struct{})
		var hashes [][]byte

		addCert := func(c *x509.Certificate) {
			if c == nil || len(c.RawSubjectPublicKeyInfo) == 0 {
				return
			}
			pool.AddCert(c)
			sum := sha1.Sum(c.RawSubjectPublicKeyInfo)
			key := string(sum[:])
			if _, ok := seenHash[key]; !ok {
				seenHash[key] = struct{}{}
				h := make([]byte, 20)
				copy(h, sum[:])
				hashes = append(hashes, h)
			}
		}

		certDirs := []string{
			"/apex/com.android.conscrypt/cacerts",
			"/system/etc/security/cacerts",
			"/system/etc/security/cacerts_google",
			"/etc/ssl/certs",
		}
		for _, dir := range certDirs {
			entries, rErr := os.ReadDir(dir)
			if rErr != nil {
				continue
			}
			for _, ent := range entries {
				if ent.IsDir() {
					continue
				}
				fullPath := filepath.Join(dir, ent.Name())
				data, fErr := os.ReadFile(fullPath)
				if fErr != nil || len(data) == 0 {
					continue
				}
				if c, pErr := x509.ParseCertificate(data); pErr == nil {
					addCert(c)
				} else if certs, psErr := parseCertificatesFromPEMBytes(data); psErr == nil {
					for _, c := range certs {
						addCert(c)
					}
				}
			}
		}
		ikev2SystemPool = pool
		ikev2SystemHashes = hashes
	})
	return ikev2SystemPool, ikev2SystemHashes
}

func getRamerVerifiedRootCAs() *x509.CertPool {
	pool, _ := loadIkev2SystemRoots()
	return pool
}

func parseCertificatesFromPEMBytes(data []byte) ([]*x509.Certificate, error) {
	const begin = "-----BEGIN CERTIFICATE-----"
	const end = "-----END CERTIFICATE-----"
	var out []*x509.Certificate
	s := string(data)
	for {
		i := strings.Index(s, begin)
		if i < 0 {
			break
		}
		s = s[i+len(begin):]
		j := strings.Index(s, end)
		if j < 0 {
			break
		}
		b64 := strings.Map(func(r rune) rune {
			if r == ' ' || r == '\r' || r == '\n' || r == '\t' {
				return -1
			}
			return r
		}, s[:j])
		if der, err := decodeBase64Flexible(b64); err == nil {
			if certs, cErr := x509.ParseCertificates(der); cErr == nil {
				out = append(out, certs...)
			}
		}
		s = s[j+len(end):]
	}
	if len(out) == 0 {
		return nil, errors.New("no PEM certificates found")
	}
	return out, nil
}

func decodeBase64Flexible(s string) ([]byte, error) {
	// Standard base64 alphabet decoding without needing extra package import
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var decMap [256]int8
	for i := range decMap {
		decMap[i] = -1
	}
	for i := 0; i < len(alpha); i++ {
		decMap[alpha[i]] = int8(i)
	}
	var out []byte
	var val, valb uint32
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '=' {
			break
		}
		d := decMap[ch]
		if d < 0 {
			continue
		}
		val = (val << 6) | uint32(d)
		valb += 6
		if valb >= 8 {
			valb -= 8
			out = append(out, byte((val>>valb)&0xFF))
		}
	}
	return out, nil
}

func parseIkev2CaHashesHex(raw string) [][]byte {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	parts := strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == ',' || r == '|' || r == ';' || r == ' ' || r == '\n'
	})
	var out [][]byte
	seen := make(map[string]struct{})
	for _, p := range parts {
		b, err := hex.DecodeString(strings.TrimSpace(p))
		if err == nil && len(b) == 20 {
			key := string(b)
			if _, ok := seen[key]; !ok {
				seen[key] = struct{}{}
				out = append(out, b)
			}
		}
	}
	return out
}

func mergeIkev2CaHashes(primary, secondary [][]byte) [][]byte {
	seen := make(map[string]struct{}, len(primary)+len(secondary))
	out := make([][]byte, 0, len(primary)+len(secondary))
	for _, list := range [][][]byte{primary, secondary} {
		for _, h := range list {
			if len(h) != 20 {
				continue
			}
			key := string(h)
			if _, ok := seen[key]; !ok {
				seen[key] = struct{}{}
				out = append(out, h)
			}
		}
	}
	return out
}

func buildCERTREQPayload(hashes [][]byte, maxCount int) []byte {
	if len(hashes) == 0 {
		return nil
	}
	limit := len(hashes)
	if maxCount > 0 && limit > maxCount {
		limit = maxCount
	}
	out := make([]byte, 1, 1+limit*20)
	out[0] = 4 // X.509 Certificate - Signature (RFC 7296 §3.7)
	count := 0
	for _, h := range hashes {
		if len(h) == 20 {
			out = append(out, h...)
			count++
			if maxCount > 0 && count >= maxCount {
				break
			}
		}
	}
	if count == 0 {
		return nil
	}
	return out
}

func verifyIkev2CertIdentity(leaf *x509.Certificate, expectedID string) error {
	cleanID := strings.TrimSpace(expectedID)
	if cleanID == "" || leaf == nil {
		return nil
	}
	if err := leaf.VerifyHostname(cleanID); err == nil {
		return nil
	} else if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
		if strings.EqualFold(strings.TrimSpace(leaf.Subject.CommonName), cleanID) {
			return nil
		}
		return err
	} else {
		return err
	}
}

func verifyIkev2ServerCertificateChain(leaf *x509.Certificate, allCerts []*x509.Certificate, cfg ikev2ClientConfig, rootPool *x509.CertPool) error {
	if !cfg.AutoCA {
		return nil
	}
	if leaf == nil {
		return errors.New("سرور IKEv2 گواهی X.509 ارسال نکرد (در صورت استفاده از احراز بدون گواهی، «گواهی CA: انتخاب خودکار» را خاموش کنید)")
	}
	if rootPool != nil {
		interPool := x509.NewCertPool()
		for _, c := range allCerts {
			if c != nil && !bytes.Equal(c.Raw, leaf.Raw) {
				interPool.AddCert(c)
			}
		}
		opts := x509.VerifyOptions{
			Roots:         rootPool,
			Intermediates: interPool,
			// IPsec/strongSwan server certs often use iKEIntermediate EKU (1.3.6.1.5.5.8.2.2) instead of serverAuth
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}
		if _, err := leaf.Verify(opts); err != nil {
			return fmt.Errorf("گواهی سرور IKEv2 توسط گواهی‌های سیستم (Auto-CA) تایید نشد (%v) — برای گواهی‌های خصوصی «گواهی CA: انتخاب خودکار» را خاموش کنید", err)
		}
	}
	expectedID := strings.TrimSpace(cfg.ServerIdentity)
	if expectedID == "" && net.ParseIP(cfg.Host) == nil {
		expectedID = cfg.Host
	}
	if expectedID != "" {
		if err := verifyIkev2CertIdentity(leaf, expectedID); err != nil {
			return fmt.Errorf("هویت سرور (%s) با گواهی سرور تطابق ندارد: %w", expectedID, err)
		}
	}
	return nil
}

func verifyIKEPeerAuth(authBody []byte, certs []*x509.Certificate, signedOctets []byte) (*x509.Certificate, error) {
	if len(authBody) < 4 {
		return nil, errors.New("truncated AUTH payload")
	}
	authMethod := authBody[0]
	sigData := authBody[4:]

	if len(certs) == 0 {
		if authMethod == ikeAuthPSK {
			return nil, nil
		}
		return nil, errors.New("server did not send CERT payload for signature verification")
	}

	verifyECDSA := func(ecPub *ecdsa.PublicKey, digest []byte, sig []byte) error {
		if ecdsa.VerifyASN1(ecPub, digest, sig) {
			return nil
		}
		half := len(sig) / 2
		if half > 0 && len(sig)%2 == 0 {
			r := new(big.Int).SetBytes(sig[:half])
			s := new(big.Int).SetBytes(sig[half:])
			if ecdsa.Verify(ecPub, digest, r, s) {
				return nil
			}
		}
		return errors.New("ECDSA signature verification failed")
	}

	verifyWithCert := func(cert *x509.Certificate) error {
		if cert == nil {
			return errors.New("nil server certificate")
		}
		pub := cert.PublicKey
		switch authMethod {
		case ikeAuthRSASig:
			rsaPub, ok := pub.(*rsa.PublicKey)
			if !ok {
				return errors.New("AUTH RSA-SHA1 requires RSA certificate")
			}
			digest := sha1.Sum(signedOctets)
			return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA1, digest[:], sigData)

		case ikeAuthECDSA256, ikeAuthECDSA384, ikeAuthECDSA521:
			ecPub, ok := pub.(*ecdsa.PublicKey)
			if !ok {
				return errors.New("AUTH ECDSA requires EC certificate")
			}
			var digest []byte
			switch authMethod {
			case ikeAuthECDSA256:
				s := sha256.Sum256(signedOctets)
				digest = s[:]
			case ikeAuthECDSA384:
				s := sha512.Sum384(signedOctets)
				digest = s[:]
			default:
				s := sha512.Sum512(signedOctets)
				digest = s[:]
			}
			return verifyECDSA(ecPub, digest, sigData)

		case ikeAuthDigitalSig:
			if len(sigData) < 2 {
				return errors.New("short RFC 7427 signature")
			}
			algLen := int(sigData[0])
			if 1+algLen > len(sigData) {
				return errors.New("invalid RFC 7427 ASN.1 length")
			}
			algDER := sigData[1 : 1+algLen]
			rawSig := sigData[1+algLen:]

			var algID pkix.AlgorithmIdentifier
			if _, err := asn1.Unmarshal(algDER, &algID); err != nil {
				return fmt.Errorf("invalid RFC 7427 AlgorithmIdentifier: %w", err)
			}
			oid := algID.Algorithm.String()
			switch oid {
			case "1.2.840.113549.1.1.11": // sha256WithRSAEncryption
				rsaPub, ok := pub.(*rsa.PublicKey)
				if !ok {
					return errors.New("RSA pubkey mismatch")
				}
				d := sha256.Sum256(signedOctets)
				return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, d[:], rawSig)
			case "1.2.840.113549.1.1.12": // sha384WithRSAEncryption
				rsaPub, ok := pub.(*rsa.PublicKey)
				if !ok {
					return errors.New("RSA pubkey mismatch")
				}
				d := sha512.Sum384(signedOctets)
				return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA384, d[:], rawSig)
			case "1.2.840.113549.1.1.13": // sha512WithRSAEncryption
				rsaPub, ok := pub.(*rsa.PublicKey)
				if !ok {
					return errors.New("RSA pubkey mismatch")
				}
				d := sha512.Sum512(signedOctets)
				return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA512, d[:], rawSig)
			case "1.2.840.113549.1.1.5": // sha1WithRSAEncryption
				rsaPub, ok := pub.(*rsa.PublicKey)
				if !ok {
					return errors.New("RSA pubkey mismatch")
				}
				d := sha1.Sum(signedOctets)
				return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA1, d[:], rawSig)
			case "1.2.840.113549.1.1.10": // RSASSA-PSS
				rsaPub, ok := pub.(*rsa.PublicKey)
				if !ok {
					return errors.New("RSA-PSS pubkey mismatch")
				}
				d256 := sha256.Sum256(signedOctets)
				if rsa.VerifyPSS(rsaPub, crypto.SHA256, d256[:], rawSig, nil) == nil {
					return nil
				}
				d384 := sha512.Sum384(signedOctets)
				if rsa.VerifyPSS(rsaPub, crypto.SHA384, d384[:], rawSig, nil) == nil {
					return nil
				}
				d512 := sha512.Sum512(signedOctets)
				return rsa.VerifyPSS(rsaPub, crypto.SHA512, d512[:], rawSig, nil)
			case "1.2.840.10045.4.3.2": // ecdsa-with-SHA256
				ecPub, ok := pub.(*ecdsa.PublicKey)
				if !ok {
					return errors.New("ECDSA pubkey mismatch")
				}
				d := sha256.Sum256(signedOctets)
				return verifyECDSA(ecPub, d[:], rawSig)
			case "1.2.840.10045.4.3.3": // ecdsa-with-SHA384
				ecPub, ok := pub.(*ecdsa.PublicKey)
				if !ok {
					return errors.New("ECDSA pubkey mismatch")
				}
				d := sha512.Sum384(signedOctets)
				return verifyECDSA(ecPub, d[:], rawSig)
			case "1.2.840.10045.4.3.4": // ecdsa-with-SHA512
				ecPub, ok := pub.(*ecdsa.PublicKey)
				if !ok {
					return errors.New("ECDSA pubkey mismatch")
				}
				d := sha512.Sum512(signedOctets)
				return verifyECDSA(ecPub, d[:], rawSig)
			case "1.3.101.112": // Ed25519
				edPub, ok := pub.(ed25519.PublicKey)
				if !ok {
					return errors.New("Ed25519 pubkey mismatch")
				}
				if ed25519.Verify(edPub, signedOctets, rawSig) {
					return nil
				}
				return errors.New("Ed25519 verification failed")
			default:
				return fmt.Errorf("unsupported RFC 7427 signature OID %s", oid)
			}

		default:
			return fmt.Errorf("unsupported server AUTH method %d", authMethod)
		}
	}

	// Prefer leaf (non-CA) certificates first in case strongSwan includes intermediate CA certs in CERT payloads
	var firstErr error
	for _, c := range certs {
		if c != nil && !c.IsCA {
			if err := verifyWithCert(c); err == nil {
				return c, nil
			} else if firstErr == nil {
				firstErr = err
			}
		}
	}
	for _, c := range certs {
		if c != nil && c.IsCA {
			if err := verifyWithCert(c); err == nil {
				return c, nil
			} else if firstErr == nil {
				firstErr = err
			}
		}
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return nil, errors.New("server signature verification failed")
}

// ---------- ESP Data Plane Cipher & Anti-Replay ----------

type espSA struct {
	SPI        uint32
	EncrID     uint16
	EncrKeyLen int
	Salt       []byte
	AEAD       cipher.AEAD
	CBCBlock   cipher.Block
	IntegID    uint16
	IntegKey   []byte
	IntegHash  func() hash.Hash
	IntegICV   int
	Seq        atomic.Uint32

	replayMu     sync.Mutex
	replayMaxSeq uint64
	replayWindow uint64
}

func newESPSA(spi uint32, encrID uint16, encrKeyMat []byte, integID uint16, integKey []byte) (*espSA, error) {
	sa := &espSA{
		SPI:     spi,
		EncrID:  encrID,
		IntegID: integID,
	}
	switch encrID {
	case ikeEncrChaCha20Poly1305:
		if len(encrKeyMat) < 36 {
			return nil, errors.New("short chacha20poly1305 ESP key")
		}
		aead, err := chacha20poly1305.New(encrKeyMat[:32])
		if err != nil {
			return nil, err
		}
		sa.AEAD = aead
		sa.Salt = append([]byte(nil), encrKeyMat[32:36]...)
		sa.EncrKeyLen = 32
	case ikeEncrAESGCM16:
		if len(encrKeyMat) < 20 {
			return nil, errors.New("short aes-gcm ESP key")
		}
		kLen := len(encrKeyMat) - 4
		blk, err := aes.NewCipher(encrKeyMat[:kLen])
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCMWithNonceSize(blk, 12)
		if err != nil {
			return nil, err
		}
		sa.AEAD = aead
		sa.Salt = append([]byte(nil), encrKeyMat[kLen:kLen+4]...)
		sa.EncrKeyLen = kLen
	case ikeEncrAESCBC:
		blk, err := aes.NewCipher(encrKeyMat)
		if err != nil {
			return nil, err
		}
		hFn, _, icv := ikeIntegHashFunc(integID)
		if hFn == nil {
			return nil, fmt.Errorf("unsupported ESP integ %d", integID)
		}
		sa.CBCBlock = blk
		sa.EncrKeyLen = len(encrKeyMat)
		sa.IntegHash = hFn
		sa.IntegKey = append([]byte(nil), integKey...)
		sa.IntegICV = icv
	default:
		return nil, fmt.Errorf("unsupported ESP cipher %d", encrID)
	}
	return sa, nil
}

func (sa *espSA) encryptPacket(ipPkt []byte) ([]byte, error) {
	if len(ipPkt) < 20 {
		return nil, errors.New("short IP packet")
	}
	var nextProto uint8 = 4 // IPv4
	if ipPkt[0]>>4 == 6 {
		nextProto = 41 // IPv6
	}
	seq := sa.Seq.Add(1)

	if sa.AEAD != nil {
		iv := make([]byte, 8)
		if _, err := rand.Read(iv); err != nil {
			return nil, err
		}
		// Align (payload + pad + 2) to 4 bytes
		padLen := (4 - ((len(ipPkt) + 2) % 4)) % 4
		plain := make([]byte, len(ipPkt)+padLen+2)
		copy(plain, ipPkt)
		for i := 0; i < padLen; i++ {
			plain[len(ipPkt)+i] = byte(i + 1)
		}
		plain[len(plain)-2] = byte(padLen)
		plain[len(plain)-1] = nextProto

		var espHdr [8]byte
		binary.BigEndian.PutUint32(espHdr[0:4], sa.SPI)
		binary.BigEndian.PutUint32(espHdr[4:8], seq)

		var nonce [12]byte
		copy(nonce[0:4], sa.Salt)
		copy(nonce[4:12], iv)

		ct := sa.AEAD.Seal(nil, nonce[:], plain, espHdr[:])
		out := make([]byte, 16+len(ct))
		copy(out[0:8], espHdr[:])
		copy(out[8:16], iv)
		copy(out[16:], ct)
		return out, nil
	}

	// CBC + HMAC
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	padLen := (aes.BlockSize - ((len(ipPkt) + 2) % aes.BlockSize)) % aes.BlockSize
	plain := make([]byte, len(ipPkt)+padLen+2)
	copy(plain, ipPkt)
	for i := 0; i < padLen; i++ {
		plain[len(ipPkt)+i] = byte(i + 1)
	}
	plain[len(plain)-2] = byte(padLen)
	plain[len(plain)-1] = nextProto

	ct := make([]byte, len(plain))
	cipher.NewCBCEncrypter(sa.CBCBlock, iv).CryptBlocks(ct, plain)

	out := make([]byte, 8+len(iv)+len(ct)+sa.IntegICV)
	binary.BigEndian.PutUint32(out[0:4], sa.SPI)
	binary.BigEndian.PutUint32(out[4:8], seq)
	copy(out[8:8+len(iv)], iv)
	copy(out[8+len(iv):8+len(iv)+len(ct)], ct)

	mac := hmac.New(sa.IntegHash, sa.IntegKey)
	mac.Write(out[:8+len(iv)+len(ct)])
	copy(out[8+len(iv)+len(ct):], mac.Sum(nil)[:sa.IntegICV])
	return out, nil
}

func (sa *espSA) checkReplayAndUpdate(seq uint32) bool {
	s := uint64(seq)
	if s == 0 {
		return false
	}
	sa.replayMu.Lock()
	defer sa.replayMu.Unlock()
	if s > sa.replayMaxSeq {
		shift := s - sa.replayMaxSeq
		if shift >= 64 {
			sa.replayWindow = 1
		} else {
			sa.replayWindow = (sa.replayWindow << shift) | 1
		}
		sa.replayMaxSeq = s
		return true
	}
	diff := sa.replayMaxSeq - s
	if diff >= 64 {
		return false
	}
	mask := uint64(1) << diff
	if sa.replayWindow&mask != 0 {
		return false
	}
	sa.replayWindow |= mask
	return true
}

func (sa *espSA) decryptPacket(pkt []byte) ([]byte, uint8, error) {
	if len(pkt) < 16 {
		return nil, 0, errors.New("short ESP packet")
	}
	spi := binary.BigEndian.Uint32(pkt[0:4])
	if spi != sa.SPI {
		return nil, 0, errors.New("ESP SPI mismatch")
	}
	seq := binary.BigEndian.Uint32(pkt[4:8])

	var plain []byte
	if sa.AEAD != nil {
		if len(pkt) < 16+sa.AEAD.Overhead()+2 {
			return nil, 0, errors.New("short AEAD ESP packet")
		}
		var nonce [12]byte
		copy(nonce[0:4], sa.Salt)
		copy(nonce[4:12], pkt[8:16])
		var err error
		plain, err = sa.AEAD.Open(nil, nonce[:], pkt[16:], pkt[0:8])
		if err != nil {
			return nil, 0, err
		}
	} else {
		minLen := 8 + aes.BlockSize + aes.BlockSize + sa.IntegICV
		if len(pkt) < minLen {
			return nil, 0, errors.New("short CBC ESP packet")
		}
		authEnd := len(pkt) - sa.IntegICV
		mac := hmac.New(sa.IntegHash, sa.IntegKey)
		mac.Write(pkt[:authEnd])
		if !hmac.Equal(mac.Sum(nil)[:sa.IntegICV], pkt[authEnd:]) {
			return nil, 0, errors.New("ESP HMAC mismatch")
		}
		iv := pkt[8 : 8+aes.BlockSize]
		ct := pkt[8+aes.BlockSize : authEnd]
		if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
			return nil, 0, errors.New("invalid ESP CBC length")
		}
		plain = make([]byte, len(ct))
		cipher.NewCBCDecrypter(sa.CBCBlock, iv).CryptBlocks(plain, ct)
	}

	if !sa.checkReplayAndUpdate(seq) {
		return nil, 0, errors.New("ESP replay packet")
	}
	if len(plain) < 2 {
		return nil, 0, errors.New("short decrypted ESP payload")
	}
	padLen := int(plain[len(plain)-2])
	nextProto := plain[len(plain)-1]
	if padLen+2 > len(plain) {
		return nil, 0, errors.New("invalid ESP padding")
	}
	return plain[:len(plain)-2-padLen], nextProto, nil
}

func deriveESPKeymat(skD []byte, prfID uint16, ni, nr []byte, espEncrID uint16, espEncrKeyLen int, espIntegID uint16, spiOut, spiIn uint32) (*espSA, *espSA, error) {
	isAEAD := espEncrID == ikeEncrAESGCM16 || espEncrID == ikeEncrChaCha20Poly1305
	encMatLen := espEncrKeyLen
	if isAEAD {
		encMatLen += 4
	}
	_, integKeyLen, _ := ikeIntegHashFunc(espIntegID)
	if isAEAD {
		integKeyLen = 0
	}
	seed := make([]byte, 0, len(ni)+len(nr))
	seed = append(seed, ni...)
	seed = append(seed, nr...)
	total := 2 * (encMatLen + integKeyLen)
	mat := ikePRFPlus(prfID, skD, seed, total)

	off := 0
	take := func(n int) []byte {
		if n <= 0 {
			return nil
		}
		s := mat[off : off+n]
		off += n
		return s
	}
	initEnc := take(encMatLen)
	initInt := take(integKeyLen)
	respEnc := take(encMatLen)
	respInt := take(integKeyLen)

	outSA, err := newESPSA(spiOut, espEncrID, initEnc, espIntegID, initInt)
	if err != nil {
		return nil, nil, err
	}
	inSA, err := newESPSA(spiIn, espEncrID, respEnc, espIntegID, respInt)
	if err != nil {
		return nil, nil, err
	}
	return outSA, inSA, nil
}

// ---------- UDP / Aether Packet Transport Wrapper ----------

type ikev2UdpTransport struct {
	mu          sync.Mutex
	host        string
	port        int
	natTActive  bool
	directConn  *net.UDPConn
	aetherConn  net.Conn // *gonet.UDPConn when viaAether=true
	aetherNet   *netstack.Net
	remoteIP    net.IP
	localIP     net.IP
	localPort   uint16
	closed      atomic.Bool
	ikeRxCh     chan []byte
	espRxCh     chan []byte
	stopOnce    sync.Once
	rxGen       atomic.Uint64
}

func resolveIkev2HostIP(ctx context.Context, host string, aetherNet *netstack.Net) (net.IP, error) {
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	if ip := net.ParseIP(cleanHost); ip != nil {
		return ip, nil
	}
	if aetherNet != nil {
		rCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		ips, err := aetherNet.LookupContextHost(rCtx, cleanHost)
		if err == nil && len(ips) > 0 {
			for _, ipStr := range ips {
				if ip := net.ParseIP(ipStr); ip != nil && ip.To4() != nil {
					return ip, nil
				}
			}
			if ip := net.ParseIP(ips[0]); ip != nil {
				return ip, nil
			}
		}
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", cleanHost)
	if err == nil && len(ips) > 0 {
		return ips[0], nil
	}
	ipsAny, err2 := net.DefaultResolver.LookupIPAddr(ctx, cleanHost)
	if err2 == nil && len(ipsAny) > 0 {
		return ipsAny[0].IP, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, err2
}

func openIkev2UdpTransport(ctx context.Context, host string, port int, aetherNet *netstack.Net) (*ikev2UdpTransport, error) {
	if port <= 0 || port > 65535 {
		port = 4500
	}
	remoteIP, err := resolveIkev2HostIP(ctx, host, aetherNet)
	if err != nil {
		return nil, fmt.Errorf("عدم امکان تبدیل آدرس سرور %s: %w", host, err)
	}
	t := &ikev2UdpTransport{
		host:       host,
		port:       port,
		natTActive: port != 500,
		aetherNet:  aetherNet,
		remoteIP:   remoteIP,
		ikeRxCh:    make(chan []byte, 256),
		espRxCh:    make(chan []byte, 4096),
	}
	if err := t.dialPort(ctx, port); err != nil {
		return nil, err
	}
	return t, nil
}

func (t *ikev2UdpTransport) dialPort(ctx context.Context, port int) error {
	t.mu.Lock()
	if t.directConn != nil {
		_ = t.directConn.Close()
		t.directConn = nil
	}
	if t.aetherConn != nil {
		_ = t.aetherConn.Close()
		t.aetherConn = nil
	}
	t.port = port
	t.natTActive = port != 500
	gen := t.rxGen.Add(1)

	target := net.JoinHostPort(t.remoteIP.String(), strconv.Itoa(port))
	if t.aetherNet != nil {
		c, err := t.aetherNet.DialContext(ctx, "udp", target)
		if err != nil {
			t.mu.Unlock()
			return err
		}
		t.aetherConn = c
		t.localIP = net.IPv4(172, 16, 0, 2)
		if ua, ok := c.LocalAddr().(*net.UDPAddr); ok && ua != nil {
			if ua.IP != nil {
				t.localIP = ua.IP
			}
			t.localPort = uint16(ua.Port)
		} else {
			t.localPort = 45000
		}
		t.mu.Unlock()
		go t.readLoop(c, gen)
		return nil
	}

	raddr := &net.UDPAddr{IP: t.remoteIP, Port: port}
	uc, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		t.mu.Unlock()
		return err
	}
	_ = uc.SetReadBuffer(4 * 1024 * 1024)
	_ = uc.SetWriteBuffer(4 * 1024 * 1024)
	t.directConn = uc
	if la, ok := uc.LocalAddr().(*net.UDPAddr); ok && la != nil {
		t.localIP = la.IP
		t.localPort = uint16(la.Port)
	} else {
		t.localIP = net.IPv4(127, 0, 0, 1)
		t.localPort = 45000
	}
	t.mu.Unlock()
	go t.readLoop(uc, gen)
	return nil
}

func (t *ikev2UdpTransport) readLoop(conn net.Conn, gen uint64) {
	defer func() { _ = recover() }()
	buf := make([]byte, 8192)
	for !t.closed.Load() && t.rxGen.Load() == gen {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		if t.rxGen.Load() != gen {
			return
		}
		if n == 1 && buf[0] == 0xFF {
			continue // NAT-T keepalive
		}
		pkt := append([]byte(nil), buf[:n]...)
		if t.natTActive {
			if len(pkt) >= 4 && pkt[0] == 0 && pkt[1] == 0 && pkt[2] == 0 && pkt[3] == 0 {
				if len(pkt) > 4 {
					select {
					case t.ikeRxCh <- pkt[4:]:
					default:
					}
				}
			} else if len(pkt) >= 16 {
				select {
				case t.espRxCh <- pkt:
				default:
				}
			}
		} else {
			// Direct port 500 IKE packet (first 4 bytes non-zero InitiatorSPI)
			if len(pkt) >= ikeHeaderLen {
				select {
				case t.ikeRxCh <- pkt:
				default:
				}
			}
		}
	}
}

func (t *ikev2UdpTransport) sendIKE(pkt []byte) error {
	t.mu.Lock()
	var c net.Conn = t.directConn
	if t.aetherConn != nil {
		c = t.aetherConn
	}
	natT := t.natTActive
	t.mu.Unlock()
	if c == nil {
		return errors.New("udp transport closed")
	}
	if natT {
		framed := make([]byte, 4+len(pkt))
		copy(framed[4:], pkt)
		_, err := c.Write(framed)
		return err
	}
	_, err := c.Write(pkt)
	return err
}

func (t *ikev2UdpTransport) sendESP(pkt []byte) error {
	t.mu.Lock()
	var c net.Conn = t.directConn
	if t.aetherConn != nil {
		c = t.aetherConn
	}
	t.mu.Unlock()
	if c == nil {
		return errors.New("udp transport closed")
	}
	_, err := c.Write(pkt)
	return err
}

func (t *ikev2UdpTransport) sendKeepalive() {
	t.mu.Lock()
	var c net.Conn = t.directConn
	if t.aetherConn != nil {
		c = t.aetherConn
	}
	natT := t.natTActive
	t.mu.Unlock()
	if c != nil && natT {
		_, _ = c.Write([]byte{0xFF})
	}
}

func (t *ikev2UdpTransport) Close() {
	t.stopOnce.Do(func() {
		t.closed.Store(true)
		t.mu.Lock()
		if t.directConn != nil {
			_ = t.directConn.Close()
			t.directConn = nil
		}
		if t.aetherConn != nil {
			_ = t.aetherConn.Close()
			t.aetherConn = nil
		}
		t.mu.Unlock()
	})
}

// ---------- Full StrongSwan-Compatible IKEv2 Session ----------

type ikev2ClientConfig struct {
	Host           string
	Port           int
	ServerIdentity string
	Username       string
	Password       string
	ViaAether      bool
	AutoCA         bool
	CaHashes       [][]byte
	MTU            int
	MaxWireIKE     int
	AntiThrottle   bool
	FlowRotate     bool
}

type ikev2Session struct {
	cfg              ikev2ClientConfig
	sock             *ikev2UdpTransport
	keysMu           sync.RWMutex
	keys             *ikeSAKeys
	prevKeys         *ikeSAKeys
	spiI             [8]byte
	spiR             [8]byte
	nextID           atomic.Uint32
	espMu            sync.RWMutex
	espOut           *espSA
	espIn            *espSA
	prevEspIn        *espSA
	espSuite         struct {
		encrID     uint16
		encrKeyLen int
		integID    uint16
	}
	tunDev           tun.Device
	tnet             *netstack.Net
	closed           atomic.Bool
	dpdDead          atomic.Bool
	lastInboundNano  atomic.Int64
	lastOutboundNano atomic.Int64
	lastDpdAckNano   atomic.Int64
	closeCh          chan struct{}
	closeOnce        sync.Once
	fragBuf          map[uint32]*ikeFragAccumulator
}

type ikeFragAccumulator struct {
	total     uint16
	firstType uint8
	parts     map[uint16][]byte
}

func (s *ikev2Session) currentKeysSnapshot() (*ikeSAKeys, *ikeSAKeys, [8]byte, [8]byte) {
	s.keysMu.RLock()
	k := s.keys
	pk := s.prevKeys
	si := s.spiI
	sr := s.spiR
	s.keysMu.RUnlock()
	if k != nil && (k.HdrSPIi != [8]byte{} || k.HdrSPIr != [8]byte{}) {
		si = k.HdrSPIi
		sr = k.HdrSPIr
	}
	return k, pk, si, sr
}

func (s *ikev2Session) Close() {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.closeCh)
		keys, _, spiI, spiR := s.currentKeysSnapshot()
		if keys != nil && s.sock != nil {
			// Best-effort fast DELETE IKE_SA without blocking tunnel teardown
			delBody := []byte{ikeProtoIKE, 0, 0, 0}
			msgID := s.nextID.Add(1)
			if pkt, err := encryptIKEMessage(keys, spiI, spiR, ikeExchangeInformational, keys.InitFlag, msgID, []ikePayload{{Type: ikePayloadDelete, Body: delBody}}); err == nil {
				doneCh := make(chan struct{})
				go func(sock *ikev2UdpTransport, p []byte) {
					defer close(doneCh)
					sock.mu.Lock()
					var c net.Conn = sock.directConn
					if sock.aetherConn != nil {
						c = sock.aetherConn
					}
					sock.mu.Unlock()
					if c != nil {
						_ = c.SetWriteDeadline(time.Now().Add(150 * time.Millisecond))
					}
					_ = sock.sendIKE(p)
				}(s.sock, pkt)
				select {
				case <-doneCh:
				case <-time.After(160 * time.Millisecond):
				}
			}
		}
		if s.tunDev != nil {
			_ = s.tunDev.Close()
		}
		if s.sock != nil {
			s.sock.Close()
		}
	})
}

func (s *ikev2Session) waitIKEMsg(ctx context.Context, expectExchange uint8, expectMsgID uint32, retransmitPkt []byte) ([]byte, error) {
	rtxTicker := time.NewTicker(1100 * time.Millisecond)
	defer rtxTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-s.closeCh:
			return nil, errors.New("ikev2 session closed")
		case raw := <-s.sock.ikeRxCh:
			if len(raw) < ikeHeaderLen {
				continue
			}
			ex := raw[18]
			mID := binary.BigEndian.Uint32(raw[20:24])
			if bytes.Equal(raw[0:8], s.spiI[:]) && ex == expectExchange && mID == expectMsgID {
				return raw, nil
			}
		case <-rtxTicker.C:
			if len(retransmitPkt) > 0 {
				_ = s.sock.sendIKE(retransmitPkt)
			}
		}
	}
}

func (s *ikev2Session) sendIKEPkts(pkts [][]byte) error {
	for _, pkt := range pkts {
		if len(pkt) == 0 {
			continue
		}
		if err := s.sock.sendIKE(pkt); err != nil {
			return err
		}
	}
	return nil
}

func (s *ikev2Session) waitDecryptedResponse(ctx context.Context, expectExchange uint8, expectMsgID uint32, retransmitPkts [][]byte) (*ikeDecryptedPacket, []ikePayload, error) {
	rtxTicker := time.NewTicker(1200 * time.Millisecond)
	defer rtxTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-s.closeCh:
			return nil, nil, errors.New("ikev2 session closed")
		case raw := <-s.sock.ikeRxCh:
			if len(raw) < ikeHeaderLen || !bytes.Equal(raw[0:8], s.spiI[:]) {
				continue
			}
			dec, err := decryptIKEMessage(s.keys, raw, true)
			if err != nil {
				continue
			}
			if dec.ExchangeType != expectExchange || dec.MsgID != expectMsgID {
				continue
			}
			if dec.IsFragment {
				acc := s.fragBuf[dec.MsgID]
				if acc == nil || acc.total != dec.TotalFrags {
					acc = &ikeFragAccumulator{
						total: dec.TotalFrags,
						parts: make(map[uint16][]byte),
					}
					s.fragBuf[dec.MsgID] = acc
				}
				if dec.FragNum == 1 {
					acc.firstType = dec.FirstInnerType
				}
				acc.parts[dec.FragNum] = dec.PlainBytes
				if len(acc.parts) < int(acc.total) {
					continue
				}
				var full bytes.Buffer
				ok := true
				for i := uint16(1); i <= acc.total; i++ {
					part, has := acc.parts[i]
					if !has {
						ok = false
						break
					}
					full.Write(part)
				}
				if !ok {
					continue
				}
				delete(s.fragBuf, dec.MsgID)
				dec.FirstInnerType = acc.firstType
				dec.PlainBytes = full.Bytes()
			}
			payloads, pErr := parseIKEPayloads(dec.FirstInnerType, dec.PlainBytes)
			if pErr != nil {
				return nil, nil, pErr
			}
			return dec, payloads, nil
		case <-rtxTicker.C:
			if len(retransmitPkts) > 0 {
				_ = s.sendIKEPkts(retransmitPkts)
			}
		}
	}
}

func selectIKESuiteFromProposal(prop ikeProposalSpec) (ikeCipherSuite, bool) {
	var s ikeCipherSuite
	for _, tr := range prop.Transforms {
		switch tr.Type {
		case ikeTransformEncr:
			if s.EncrID != 0 {
				continue
			}
			switch tr.ID {
			case ikeEncrChaCha20Poly1305:
				s.EncrID = tr.ID
				s.IsAEAD = true
				s.EncrKeyLen = 32
				s.EncrSaltLen = 4
			case ikeEncrAESGCM16:
				s.EncrID = tr.ID
				s.IsAEAD = true
				kl := int(tr.KeyBits) / 8
				if kl == 0 {
					kl = 16
				}
				s.EncrKeyLen = kl
				s.EncrSaltLen = 4
			case ikeEncrAESCBC:
				s.EncrID = tr.ID
				s.IsAEAD = false
				kl := int(tr.KeyBits) / 8
				if kl == 0 {
					kl = 16
				}
				s.EncrKeyLen = kl
			}
		case ikeTransformPRF:
			if s.PRFID != 0 {
				continue
			}
			switch tr.ID {
			case ikePRFHMACSHA256:
				s.PRFID = tr.ID
				s.PRFKeyLen = 32
			case ikePRFHMACSHA384:
				s.PRFID = tr.ID
				s.PRFKeyLen = 48
			case ikePRFHMACSHA512:
				s.PRFID = tr.ID
				s.PRFKeyLen = 64
			case ikePRFHMACSHA1:
				s.PRFID = tr.ID
				s.PRFKeyLen = 20
			}
		case ikeTransformInteg:
			if s.IntegID != 0 {
				continue
			}
			_, kl, icv := ikeIntegHashFunc(tr.ID)
			if kl > 0 {
				s.IntegID = tr.ID
				s.IntegKeyLen = kl
				s.IntegICVLen = icv
			}
		case ikeTransformDH:
			if s.DHGroup == 0 && (tr.ID == ikeDHCurve25519 || tr.ID == ikeDHECP256 || tr.ID == ikeDHECP384 || tr.ID == ikeDHMODP2048 || tr.ID == ikeDHMODP3072 || tr.ID == ikeDHMODP4096 || tr.ID == ikeDHMODP1536 || tr.ID == ikeDHMODP1024) {
				s.DHGroup = tr.ID
			}
		}
	}
	if s.EncrID == 0 || s.PRFID == 0 || s.DHGroup == 0 {
		return s, false
	}
	if !s.IsAEAD && s.IntegID == 0 {
		return s, false
	}
	return s, true
}

func selectESPSuiteFromProposal(prop ikeProposalSpec) (encrID uint16, encrKeyLen int, integID uint16, spiOut uint32, ok bool) {
	if len(prop.SPI) == 4 {
		spiOut = binary.BigEndian.Uint32(prop.SPI)
	}
	for _, tr := range prop.Transforms {
		switch tr.Type {
		case ikeTransformEncr:
			if encrID != 0 {
				continue
			}
			if tr.ID == ikeEncrChaCha20Poly1305 {
				encrID = tr.ID
				encrKeyLen = 32
			} else if tr.ID == ikeEncrAESGCM16 || tr.ID == ikeEncrAESCBC {
				kl := int(tr.KeyBits) / 8
				if kl == 0 {
					kl = 16
				}
				encrID = tr.ID
				encrKeyLen = kl
			}
		case ikeTransformInteg:
			if integID == 0 {
				if fn, _, _ := ikeIntegHashFunc(tr.ID); fn != nil {
					integID = tr.ID
				}
			}
		}
	}
	isAEAD := encrID == ikeEncrAESGCM16 || encrID == ikeEncrChaCha20Poly1305
	if encrID == 0 || spiOut == 0 || (!isAEAD && integID == 0) {
		return 0, 0, 0, 0, false
	}
	return encrID, encrKeyLen, integID, spiOut, true
}

func buildChosenESPSAProposal(propNum uint8, localSPI []byte, encrID uint16, encrKeyLen int, integID uint16, peerTransforms []ikeTransform) ikeProposalSpec {
	var trs []ikeTransform
	var kb uint16
	if encrID != ikeEncrChaCha20Poly1305 && encrKeyLen > 0 {
		kb = uint16(encrKeyLen * 8)
	}
	trs = append(trs, ikeTransform{Type: ikeTransformEncr, ID: encrID, KeyBits: kb})
	if encrID != ikeEncrAESGCM16 && encrID != ikeEncrChaCha20Poly1305 && integID != 0 {
		trs = append(trs, ikeTransform{Type: ikeTransformInteg, ID: integID})
	}
	hasESN := false
	for _, tr := range peerTransforms {
		if tr.Type == ikeTransformESN && tr.ID == 0 {
			hasESN = true
			break
		}
	}
	if hasESN {
		trs = append(trs, ikeTransform{Type: ikeTransformESN, ID: 0})
	}
	return ikeProposalSpec{
		Num:        propNum,
		ProtoID:    ikeProtoESP,
		SPI:        append([]byte(nil), localSPI...),
		Transforms: trs,
	}
}

func buildChosenIKESAProposal(propNum uint8, localSPI []byte, suite ikeCipherSuite) ikeProposalSpec {
	var trs []ikeTransform
	var kb uint16
	if suite.EncrID != ikeEncrChaCha20Poly1305 && suite.EncrKeyLen > 0 {
		kb = uint16(suite.EncrKeyLen * 8)
	}
	trs = append(trs, ikeTransform{Type: ikeTransformEncr, ID: suite.EncrID, KeyBits: kb})
	trs = append(trs, ikeTransform{Type: ikeTransformPRF, ID: suite.PRFID})
	if !suite.IsAEAD && suite.IntegID != 0 {
		trs = append(trs, ikeTransform{Type: ikeTransformInteg, ID: suite.IntegID})
	}
	trs = append(trs, ikeTransform{Type: ikeTransformDH, ID: suite.DHGroup})
	return ikeProposalSpec{
		Num:        propNum,
		ProtoID:    ikeProtoIKE,
		SPI:        append([]byte(nil), localSPI...),
		Transforms: trs,
	}
}

func buildSignatureHashAlgsNotify() []byte {
	// RFC 7427 hash algorithms: SHA2-256 (2), SHA2-384 (3), SHA2-512 (4), SHA1 (1), Identity/Ed25519 (5)
	return []byte{0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x00, 0x01, 0x00, 0x05}
}

func dialAndHandshakeIkev2(ctx context.Context, cfg ikev2ClientConfig, aetherNet *netstack.Net) (*ikev2Session, error) {
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = 4500
	}
	if cfg.MTU < 1000 || cfg.MTU > 1400 {
		if cfg.ViaAether {
			cfg.MTU = 1140
		} else {
			cfg.MTU = 1260
		}
	}
	sock, err := openIkev2UdpTransport(ctx, cfg.Host, cfg.Port, aetherNet)
	if err != nil {
		return nil, err
	}

	nowNano := time.Now().UnixNano()
	sess := &ikev2Session{
		cfg:     cfg,
		sock:    sock,
		closeCh: make(chan struct{}),
		fragBuf: make(map[uint32]*ikeFragAccumulator),
	}
	sess.lastInboundNano.Store(nowNano)
	sess.lastOutboundNano.Store(nowNano)
	sess.lastDpdAckNano.Store(nowNano)
	if _, err := rand.Read(sess.spiI[:]); err != nil {
		sock.Close()
		return nil, err
	}
	if binary.BigEndian.Uint64(sess.spiI[:]) == 0 {
		sess.spiI[0] = 1
	}

	// ---------- Phase 1: IKE_SA_INIT ----------
	dhGroup := ikeDHECP256
	var cookie []byte
	ni := make([]byte, 32)
	_, _ = rand.Read(ni)

	var realMsg1, realMsg2, nr, serverPubDH []byte
	var dhKP *ikeDHKeyPair
	var chosenSuite ikeCipherSuite
	var natDetected bool
	var peerSupportsFrag bool
	triedAltPort := false

initLoop:
	for attempt := 0; attempt < 6; attempt++ {
		var keErr error
		dhKP, keErr = generateIKEDHKeyPair(dhGroup)
		if keErr != nil {
			sess.Close()
			return nil, keErr
		}
		saBytes := marshalSAPayload(buildIKEInitProposals())
		var initPayloads []ikePayload
		if len(cookie) > 0 {
			initPayloads = append(initPayloads, ikePayload{
				Type: ikePayloadNotify,
				Body: buildNotifyPayload(0, nil, ikeNotifyCookie, cookie),
			})
		}
		initPayloads = append(initPayloads,
			ikePayload{Type: ikePayloadSA, Body: saBytes},
			ikePayload{Type: ikePayloadKE, Body: buildKEPayload(dhGroup, dhKP.Pub)},
			ikePayload{Type: ikePayloadNonce, Body: ni},
			ikePayload{Type: ikePayloadNotify, Body: buildNotifyPayload(0, nil, ikeNotifyNatDetectionSourceIP, natDetectionHash(sess.spiI, [8]byte{}, sock.localIP, sock.localPort))},
			ikePayload{Type: ikePayloadNotify, Body: buildNotifyPayload(0, nil, ikeNotifyNatDetectionDestIP, natDetectionHash(sess.spiI, [8]byte{}, sock.remoteIP, uint16(sock.port)))},
			ikePayload{Type: ikePayloadNotify, Body: buildNotifyPayload(0, nil, ikeNotifyFragmentationSupported, nil)},
			ikePayload{Type: ikePayloadNotify, Body: buildNotifyPayload(0, nil, ikeNotifySignatureHashAlgs, buildSignatureHashAlgsNotify())},
		)

		firstP, bodyBytes := marshalIKEPayloads(initPayloads)
		realMsg1 = append(buildIKEHeader(sess.spiI, [8]byte{}, firstP, ikeExchangeSAInit, ikeFlagInitiator, 0, len(bodyBytes)), bodyBytes...)
		if err := sock.sendIKE(realMsg1); err != nil {
			sess.Close()
			return nil, err
		}

		waitCtx, waitCancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		raw2, wErr := sess.waitIKEMsg(waitCtx, ikeExchangeSAInit, 0, realMsg1)
		waitCancel()
		if wErr != nil {
			// Auto-fallback between 4500 <-> 500 when ISP blocks one port or gateway requires 500 for SA_INIT
			if !triedAltPort && ctx.Err() == nil {
				triedAltPort = true
				altPort := 500
				if sock.port == 500 {
					altPort = 4500
				}
				if dErr := sock.dialPort(ctx, altPort); dErr == nil {
					continue initLoop
				}
			}
			sess.Close()
			return nil, fmt.Errorf("سرور IKEv2 به IKE_SA_INIT پاسخ نداد (پورت %d): %w", sock.port, wErr)
		}

		totalLen := int(binary.BigEndian.Uint32(raw2[24:28]))
		if totalLen > len(raw2) || totalLen < ikeHeaderLen {
			continue initLoop
		}
		realMsg2 = append([]byte(nil), raw2[:totalLen]...)
		copy(sess.spiR[:], raw2[8:16])
		respPayloads, pErr := parseIKEPayloads(raw2[16], raw2[ikeHeaderLen:totalLen])
		if pErr != nil {
			continue initLoop
		}

		var gotSA bool
		for _, p := range respPayloads {
			if p.Type == ikePayloadNotify && len(p.Body) >= 4 {
				nType := binary.BigEndian.Uint16(p.Body[2:4])
				nData := p.Body[4+int(p.Body[1]):]
				switch nType {
				case ikeNotifyInvalidKEPayload:
					if len(nData) >= 2 {
						dhGroup = binary.BigEndian.Uint16(nData[0:2])
						continue initLoop
					}
				case ikeNotifyCookie:
					cookie = append([]byte(nil), nData...)
					continue initLoop
				case ikeNotifyNoProposalChosen:
					sess.Close()
					return nil, errors.New("سرور IKEv2 هیچ‌یک از پیشنهادهای رمزنگاری SA را نپذیرفت")
				case ikeNotifyFragmentationSupported:
					peerSupportsFrag = true
				case ikeNotifyNatDetectionSourceIP:
					expected := natDetectionHash(sess.spiI, sess.spiR, sock.localIP, sock.localPort)
					if !bytes.Equal(nData, expected) {
						natDetected = true
					}
				case ikeNotifyNatDetectionDestIP:
					expected := natDetectionHash(sess.spiI, sess.spiR, sock.remoteIP, uint16(sock.port))
					if !bytes.Equal(nData, expected) {
						natDetected = true
					}
				}
			} else if p.Type == ikePayloadSA {
				props, sErr := parseSAPayload(p.Body)
				if sErr == nil && len(props) > 0 {
					if suite, ok := selectIKESuiteFromProposal(props[0]); ok {
						chosenSuite = suite
						gotSA = true
					}
				}
			} else if p.Type == ikePayloadKE && len(p.Body) > 4 {
				serverPubDH = append([]byte(nil), p.Body[4:]...)
			} else if p.Type == ikePayloadNonce {
				nr = append([]byte(nil), p.Body...)
			}
		}
		if gotSA && len(serverPubDH) > 0 && len(nr) > 0 {
			break initLoop
		}
	}

	if len(serverPubDH) == 0 || chosenSuite.EncrID == 0 {
		sess.Close()
		return nil, errors.New("تبادل کلید IKE_SA_INIT با سرور کامل نشد")
	}

	sharedDH, err := dhKP.Secret(serverPubDH)
	if err != nil {
		sess.Close()
		return nil, fmt.Errorf("خطا در محاسبه کلید مشترک DH: %w", err)
	}
	keys, err := deriveIKESAKeys(chosenSuite, sess.spiI, sess.spiR, ni, nr, sharedDH)
	if err != nil {
		sess.Close()
		return nil, err
	}
	sess.keys = keys

	// If started on UDP 500 and NAT is detected, float to NAT-T port 4500 cleanly before IKE_AUTH
	if sock.port == 500 && natDetected {
		_ = sock.dialPort(ctx, 4500)
	}

	// ---------- Phase 2: IKE_AUTH + EAP-MSCHAPv2 ----------
	var localSPI [4]byte
	if _, err := rand.Read(localSPI[:]); err != nil {
		sess.Close()
		return nil, err
	}
	if binary.BigEndian.Uint32(localSPI[:]) == 0 {
		localSPI[0] = 1
	}

	idiBody := buildIDBody(cfg.Username, false)
	auth1Payloads := []ikePayload{
		{Type: ikePayloadIDi, Body: idiBody},
	}
	if strings.TrimSpace(cfg.ServerIdentity) != "" {
		auth1Payloads = append(auth1Payloads, ikePayload{
			Type: ikePayloadIDr,
			Body: buildIDBody(cfg.ServerIdentity, false),
		})
	}

	var rootPool *x509.CertPool
	if cfg.AutoCA {
		var sysHashes [][]byte
		rootPool, sysHashes = loadIkev2SystemRoots()
		allHashes := mergeIkev2CaHashes(cfg.CaHashes, sysHashes)
		maxCertReqHashes := 256
		if !peerSupportsFrag {
			maxCertReqHashes = 32
		}
		if certReqBody := buildCERTREQPayload(allHashes, maxCertReqHashes); len(certReqBody) > 0 {
			auth1Payloads = append(auth1Payloads, ikePayload{
				Type: ikePayloadCERTREQ,
				Body: certReqBody,
			})
		}
	}

	auth1Payloads = append(auth1Payloads,
		ikePayload{Type: ikePayloadNotify, Body: buildNotifyPayload(0, nil, ikeNotifyInitialContact, nil)},
		ikePayload{Type: ikePayloadNotify, Body: buildNotifyPayload(0, nil, ikeNotifyMobikeSupported, nil)},
		ikePayload{Type: ikePayloadCP, Body: buildCPRequestPayload()},
		ikePayload{Type: ikePayloadSA, Body: marshalSAPayload(buildESPChildProposals(localSPI))},
		ikePayload{Type: ikePayloadTSi, Body: buildTSAllIPv4Payload()},
		ikePayload{Type: ikePayloadTSr, Body: buildTSAllIPv4Payload()},
	)

	maxWireIKE := 1160
	if cfg.ViaAether {
		maxWireIKE = 1080
	}
	if cfg.MaxWireIKE >= 600 && cfg.MaxWireIKE <= 1280 {
		maxWireIKE = cfg.MaxWireIKE
	}
	msgID := sess.nextID.Add(1) // 1
	auth1Pkts, err := encryptIKEMessageMaybeFragmented(keys, sess.spiI, sess.spiR, ikeExchangeAuth, ikeFlagInitiator, msgID, auth1Payloads, maxWireIKE, peerSupportsFrag)
	if err != nil {
		sess.Close()
		return nil, err
	}
	if err := sess.sendIKEPkts(auth1Pkts); err != nil {
		sess.Close()
		return nil, err
	}

	var eapMSK []byte
	var serverCerts []*x509.Certificate
	var serverIDrBody, serverAuthBody []byte
	var assignedIP netip.Addr
	var assignedDNS []netip.Addr
	var espSelectedEncr, espSelectedInteg uint16
	var espSelectedEncrLen int
	var espPeerSPI uint32
	var gotServerAuth bool
	var lastAuthPkts = auth1Pkts
	var ntHashHashSaved [16]byte
	var ntRespSaved [24]byte
	var authChallengeSaved, peerChallengeSaved []byte
	authStage := "initial"

	for round := 0; round < 10; round++ {
		waitCtx, waitCancel := context.WithTimeout(ctx, 8*time.Second)
		_, resPayloads, err := sess.waitDecryptedResponse(waitCtx, ikeExchangeAuth, msgID, lastAuthPkts)
		waitCancel()
		if err != nil {
			sess.Close()
			return nil, fmt.Errorf("خطا در مرحله احراز هویت IKE_AUTH: %w", err)
		}

		var eapBody []byte
		for _, p := range resPayloads {
			switch p.Type {
			case ikePayloadIDr:
				serverIDrBody = p.Body
			case ikePayloadCERT:
				if len(p.Body) > 1 && p.Body[0] == 4 {
					if c, cErr := x509.ParseCertificate(p.Body[1:]); cErr == nil {
						serverCerts = append(serverCerts, c)
					}
				}
			case ikePayloadAUTH:
				serverAuthBody = p.Body
			case ikePayloadEAP:
				eapBody = p.Body
			case ikePayloadCP:
				ip, dns := parseCPReply(p.Body)
				if ip.IsValid() {
					assignedIP = ip
				}
				if len(dns) > 0 {
					assignedDNS = append(assignedDNS, dns...)
				}
			case ikePayloadSA:
				if props, sErr := parseSAPayload(p.Body); sErr == nil && len(props) > 0 {
					if eID, eLen, iID, pSPI, ok := selectESPSuiteFromProposal(props[0]); ok {
						espSelectedEncr, espSelectedEncrLen, espSelectedInteg, espPeerSPI = eID, eLen, iID, pSPI
					}
				}
			case ikePayloadNotify:
				if len(p.Body) >= 4 {
					nType := binary.BigEndian.Uint16(p.Body[2:4])
					switch nType {
					case ikeNotifyAuthenticationFailed:
						sess.Close()
						switch authStage {
						case "eap-success-msk":
							return nil, errors.New("تایید کلید نشست EAP-MSCHAPv2 (AUTH-MSK) توسط سرور رد شد")
						case "eap-mschapv2-challenge":
							return nil, errors.New("نام کاربری یا رمز عبور IKEv2 (EAP-MSCHAPv2) اشتباه است")
						case "initial":
							return nil, errors.New("سرور IKEv2 شناسه (IDi/Server Identity) یا درخواست اولیه IKE_AUTH را نپذیرفت")
						default:
							return nil, errors.New("نام کاربری یا رمز عبور IKEv2 (EAP-MSCHAPv2) اشتباه است یا احراز هویت رد شد")
						}
					case ikeNotifyNoProposalChosen:
						sess.Close()
						return nil, errors.New("پیشنهاد ESP توسط سرور IKEv2 پذیرفته نشد")
					case ikeNotifyFailedCPRequired:
						sess.Close()
						return nil, errors.New("سرور IKEv2 آدرس IP داخلی اختصاص نداد")
					case ikeNotifyTSUnacceptable:
						sess.Close()
						return nil, errors.New("Traffic Selector توسط سرور رد شد")
					}
				}
			}
		}

		// Verify server's first signature (+ Auto-CA trust chain & Server Identity) if received in this packet
		if !gotServerAuth && len(serverAuthBody) > 0 && len(serverIDrBody) > 0 {
			var signed bytes.Buffer
			signed.Write(realMsg2)
			signed.Write(ni)
			signed.Write(ikePRF(chosenSuite.PRFID, keys.SKpr, serverIDrBody))
			leafCert, vErr := verifyIKEPeerAuth(serverAuthBody, serverCerts, signed.Bytes())
			if vErr != nil {
				sess.Close()
				return nil, fmt.Errorf("امضای سرور IKEv2 معتبر نیست: %w", vErr)
			}
			if cfg.AutoCA {
				if caErr := verifyIkev2ServerCertificateChain(leafCert, serverCerts, cfg, rootPool); caErr != nil {
					sess.Close()
					return nil, caErr
				}
			}
			gotServerAuth = true
		}

		// Check if IKE_AUTH finished (Child SA + CP established!)
		if espPeerSPI != 0 && assignedIP.IsValid() {
			break
		}

		if len(eapBody) < 4 {
			sess.Close()
			return nil, errors.New("پاسخ EAP از سرور IKEv2 دریافت نشد")
		}
		eapCode := eapBody[0]
		eapID := eapBody[1]

		if eapCode == eapCodeFailure {
			sess.Close()
			return nil, errors.New("احراز هویت EAP-MSCHAPv2 توسط سرور رد شد (نام کاربری/رمز عبور نادرست)")
		}

		var nextPayloads []ikePayload
		if eapCode == eapCodeSuccess {
			authStage = "eap-success-msk"
			// Final IKE_AUTH request carrying AUTH(MSK) per RFC 7296 §2.16
			authKey := keys.SKpi
			if len(eapMSK) > 0 {
				authKey = eapMSK
			}
			prfPad := ikePRF(chosenSuite.PRFID, authKey, []byte("Key Pad for IKEv2"))
			var initSigned bytes.Buffer
			initSigned.Write(realMsg1)
			initSigned.Write(nr)
			initSigned.Write(ikePRF(chosenSuite.PRFID, keys.SKpi, idiBody))
			mac := ikePRF(chosenSuite.PRFID, prfPad, initSigned.Bytes())

			authPayload := make([]byte, 4+len(mac))
			authPayload[0] = ikeAuthPSK
			copy(authPayload[4:], mac)
			nextPayloads = []ikePayload{{Type: ikePayloadAUTH, Body: authPayload}}
		} else if eapCode == eapCodeRequest && len(eapBody) >= 5 {
			eapType := eapBody[4]
			switch eapType {
			case eapTypeIdentity:
				authStage = "eap-identity"
				resp := make([]byte, 5+len(cfg.Username))
				resp[0] = eapCodeResponse
				resp[1] = eapID
				binary.BigEndian.PutUint16(resp[2:4], uint16(len(resp)))
				resp[4] = eapTypeIdentity
				copy(resp[5:], cfg.Username)
				nextPayloads = []ikePayload{{Type: ikePayloadEAP, Body: resp}}

			case eapTypeMD5:
				authStage = "eap-md5"
				if len(eapBody) < 6 {
					sess.Close()
					return nil, errors.New("پاسخ EAP-MD5 ناقص")
				}
				vLen := int(eapBody[5])
				if 6+vLen > len(eapBody) {
					sess.Close()
					return nil, errors.New("چالش EAP-MD5 ناقص")
				}
				chal := eapBody[6 : 6+vLen]
				h := md5.New()
				h.Write([]byte{eapID})
				h.Write([]byte(cfg.Password))
				h.Write(chal)
				dig := h.Sum(nil)
				resp := make([]byte, 6+len(dig))
				resp[0] = eapCodeResponse
				resp[1] = eapID
				binary.BigEndian.PutUint16(resp[2:4], uint16(len(resp)))
				resp[4] = eapTypeMD5
				resp[5] = byte(len(dig))
				copy(resp[6:], dig)
				nextPayloads = []ikePayload{{Type: ikePayloadEAP, Body: resp}}

			case eapTypeGTC:
				authStage = "eap-gtc"
				resp := make([]byte, 5+len(cfg.Password))
				resp[0] = eapCodeResponse
				resp[1] = eapID
				binary.BigEndian.PutUint16(resp[2:4], uint16(len(resp)))
				resp[4] = eapTypeGTC
				copy(resp[5:], cfg.Password)
				nextPayloads = []ikePayload{{Type: ikePayloadEAP, Body: resp}}

			case eapTypeMSCHAPv2:
				if len(eapBody) < 6 {
					sess.Close()
					return nil, errors.New("بسته EAP-MSCHAPv2 ناقص است")
				}
				op := eapBody[5]
				switch op {
				case mschapOpChallenge:
					authStage = "eap-mschapv2-challenge"
					// eapCode(1) + eapID(1) + eapLen(2) + type=26(1) + op=1(1) + msID(1) + msLen(2) + valSize=16(1) + challenge(16) + name...
					if len(eapBody) < 26 {
						sess.Close()
						return nil, errors.New("چالش EAP-MSCHAPv2 ناقص است")
					}
					msID := eapBody[6]
					valSize := int(eapBody[9])
					if valSize < 16 || 10+valSize > len(eapBody) {
						sess.Close()
						return nil, errors.New("طول چالش MS-CHAPv2 نامعتبر است")
					}
					authChallengeSaved = append([]byte(nil), eapBody[10:26]...)
					peerChallengeSaved = make([]byte, 16)
					_, _ = rand.Read(peerChallengeSaved)

					ntRespSaved, ntHashHashSaved = mschapv2NtResponse(authChallengeSaved, peerChallengeSaved, cfg.Username, cfg.Password)
					eapMSK = mschapv2MasterSessionKey(ntHashHashSaved, ntRespSaved)

					// Response Value-Size = 49 (PeerChallenge[16] + Reserved[8] + NtResponse[24] + Flags[1])
					msLen := 4 + 1 + 49 + len(cfg.Username)
					totalEapLen := 5 + msLen
					resp := make([]byte, totalEapLen)
					resp[0] = eapCodeResponse
					resp[1] = eapID
					binary.BigEndian.PutUint16(resp[2:4], uint16(totalEapLen))
					resp[4] = eapTypeMSCHAPv2
					resp[5] = mschapOpResponse
					resp[6] = msID
					binary.BigEndian.PutUint16(resp[7:9], uint16(msLen))
					resp[9] = 49
					copy(resp[10:26], peerChallengeSaved)
					copy(resp[34:58], ntRespSaved[:])
					resp[58] = 0 // Flags
					copy(resp[59:], cfg.Username)
					nextPayloads = []ikePayload{{Type: ikePayloadEAP, Body: resp}}

				case mschapOpSuccess:
					authStage = "eap-mschapv2-success"
					// Verify server S=... authenticator response if present
					if len(eapBody) > 9 && len(authChallengeSaved) == 16 {
						msg := string(eapBody[9:])
						expectedS := mschapv2AuthenticatorResponse(ntHashHashSaved, ntRespSaved, peerChallengeSaved, authChallengeSaved, cfg.Username)
						if strings.Contains(msg, "S=") && !strings.Contains(strings.ToUpper(msg), expectedS) {
							sess.Close()
							return nil, errors.New("پاسخ احراز هویت متقابل MS-CHAPv2 نامعتبر است")
						}
					}
					// Send MSCHAPv2 Success Response (6 bytes)
					resp := []byte{eapCodeResponse, eapID, 0x00, 0x06, eapTypeMSCHAPv2, mschapOpSuccess}
					nextPayloads = []ikePayload{{Type: ikePayloadEAP, Body: resp}}

				case mschapOpFailure:
					sess.Close()
					failDetail := ""
					if len(eapBody) > 9 {
						failDetail = strings.TrimSpace(strings.TrimRight(string(eapBody[9:]), "\x00"))
					}
					if failDetail != "" {
						return nil, fmt.Errorf("نام کاربری یا رمز عبور EAP-MSCHAPv2 اشتباه است (%s)", failDetail)
					}
					return nil, errors.New("نام کاربری یا رمز عبور EAP-MSCHAPv2 اشتباه است")

				default:
					sess.Close()
					return nil, fmt.Errorf("اپکد ناشناخته MS-CHAPv2: %d", op)
				}

			default:
				// Politely NAK and ask for EAP-MSCHAPv2 (Type 26)
				resp := []byte{eapCodeResponse, eapID, 0x00, 0x06, eapTypeNak, eapTypeMSCHAPv2}
				nextPayloads = []ikePayload{{Type: ikePayloadEAP, Body: resp}}
			}
		} else {
			sess.Close()
			return nil, fmt.Errorf("وضعیت غیرمنتظره EAP کد=%d", eapCode)
		}

		msgID = sess.nextID.Add(1)
		nextPkts, err := encryptIKEMessageMaybeFragmented(keys, sess.spiI, sess.spiR, ikeExchangeAuth, ikeFlagInitiator, msgID, nextPayloads, maxWireIKE, peerSupportsFrag)
		if err != nil {
			sess.Close()
			return nil, err
		}
		lastAuthPkts = nextPkts
		if err := sess.sendIKEPkts(nextPkts); err != nil {
			sess.Close()
			return nil, err
		}
	}

	if !assignedIP.IsValid() || espPeerSPI == 0 {
		sess.Close()
		return nil, errors.New("تونل IKEv2 کامل نشد (IP اختصاص داده نشد یا ESP برقرار نشد)")
	}

	localSPIVal := binary.BigEndian.Uint32(localSPI[:])
	outSA, inSA, err := deriveESPKeymat(keys.SKd, chosenSuite.PRFID, ni, nr, espSelectedEncr, espSelectedEncrLen, espSelectedInteg, espPeerSPI, localSPIVal)
	if err != nil {
		sess.Close()
		return nil, err
	}
	sess.espOut = outSA
	sess.espIn = inSA
	sess.espSuite.encrID = espSelectedEncr
	sess.espSuite.encrKeyLen = espSelectedEncrLen
	sess.espSuite.integID = espSelectedInteg

	if len(assignedDNS) == 0 {
		assignedDNS = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}
	}
	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{assignedIP}, assignedDNS, cfg.MTU)
	if err != nil {
		sess.Close()
		return nil, err
	}
	sess.tunDev = tunDev
	sess.tnet = tnet

	// Launch ESP TX, ESP RX, IKE control/DPD responder, and NAT-T keepalive loops
	go sess.txTunLoop()
	go sess.rxEspLoop()
	go sess.ikeControlLoop()
	go sess.keepaliveLoop()

	return sess, nil
}

func (s *ikev2Session) txTunLoop() {
	defer func() { _ = recover() }()
	defer s.Close()
	buf := make([]byte, s.cfg.MTU+128)
	bufs := [][]byte{buf}
	sizes := []int{0}
	consecWriteErrs := 0
	for !s.closed.Load() {
		n, err := s.tunDev.Read(bufs, sizes, 0)
		if err != nil {
			return
		}
		if n > 0 && sizes[0] > 0 {
			s.espMu.RLock()
			outSA := s.espOut
			s.espMu.RUnlock()
			if outSA == nil {
				continue
			}
			espPkt, eErr := outSA.encryptPacket(buf[:sizes[0]])
			if eErr != nil {
				continue
			}
			if wErr := s.sock.sendESP(espPkt); wErr != nil {
				if s.closed.Load() || s.sock.closed.Load() {
					return
				}
				consecWriteErrs++
				if consecWriteErrs >= 40 {
					return
				}
				time.Sleep(8 * time.Millisecond)
				continue
			}
			consecWriteErrs = 0
			s.lastOutboundNano.Store(time.Now().UnixNano())
		}
	}
}

func (s *ikev2Session) rxEspLoop() {
	defer func() { _ = recover() }()
	for !s.closed.Load() {
		select {
		case <-s.closeCh:
			return
		case pkt := <-s.sock.espRxCh:
			s.espMu.RLock()
			inSA := s.espIn
			prevInSA := s.prevEspIn
			s.espMu.RUnlock()
			if inSA == nil {
				continue
			}
			plainIP, nextProto, err := inSA.decryptPacket(pkt)
			if err != nil && prevInSA != nil {
				plainIP, nextProto, err = prevInSA.decryptPacket(pkt)
			}
			if err != nil || len(plainIP) < 20 {
				continue
			}
			s.lastInboundNano.Store(time.Now().UnixNano())
			if nextProto != 4 && nextProto != 41 {
				continue
			}
			_, _ = s.tunDev.Write([][]byte{plainIP}, 0)
		}
	}
}

func (s *ikev2Session) reassembleControlFragment(dec *ikeDecryptedPacket) bool {
	if dec == nil || !dec.IsFragment {
		return true
	}
	acc := s.fragBuf[dec.MsgID]
	if acc == nil || acc.total != dec.TotalFrags {
		acc = &ikeFragAccumulator{
			total: dec.TotalFrags,
			parts: make(map[uint16][]byte),
		}
		s.fragBuf[dec.MsgID] = acc
	}
	if dec.FragNum == 1 {
		acc.firstType = dec.FirstInnerType
	}
	acc.parts[dec.FragNum] = dec.PlainBytes
	if len(acc.parts) < int(acc.total) {
		return false
	}
	var full bytes.Buffer
	for i := uint16(1); i <= acc.total; i++ {
		part, has := acc.parts[i]
		if !has {
			return false
		}
		full.Write(part)
	}
	delete(s.fragBuf, dec.MsgID)
	dec.FirstInnerType = acc.firstType
	dec.PlainBytes = full.Bytes()
	return true
}

func (s *ikev2Session) ikeControlLoop() {
	defer func() { _ = recover() }()
	for !s.closed.Load() {
		select {
		case <-s.closeCh:
			return
		case raw := <-s.sock.ikeRxCh:
			if len(raw) < ikeHeaderLen {
				continue
			}
			keys, prevKeys, spiI, spiR := s.currentKeysSnapshot()
			if keys == nil {
				continue
			}
			useKeys := keys
			useSpiI, useSpiR := spiI, spiR
			var dec *ikeDecryptedPacket
			var err error

			if bytes.Equal(raw[0:8], spiI[:]) || bytes.Equal(raw[8:16], spiR[:]) {
				dec, err = decryptIKEMessage(keys, raw, true)
			} else if prevKeys != nil && (bytes.Equal(raw[0:8], prevKeys.HdrSPIi[:]) || bytes.Equal(raw[8:16], prevKeys.HdrSPIr[:])) {
				useKeys = prevKeys
				useSpiI, useSpiR = prevKeys.HdrSPIi, prevKeys.HdrSPIr
				dec, err = decryptIKEMessage(prevKeys, raw, true)
			} else {
				continue
			}
			if err != nil {
				continue
			}
			nowNano := time.Now().UnixNano()
			s.lastInboundNano.Store(nowNano)

			if !s.reassembleControlFragment(dec) {
				continue
			}

			// Track DPD / INFORMATIONAL replies from responder
			if dec.Flags&ikeFlagResponse != 0 {
				if dec.ExchangeType == ikeExchangeInformational {
					s.lastDpdAckNano.Store(nowNano)
				}
				continue
			}
			payloads, pErr := parseIKEPayloads(dec.FirstInnerType, dec.PlainBytes)
			if pErr != nil {
				continue
			}
			switch dec.ExchangeType {
			case ikeExchangeInformational:
				var ackDeletes []ikePayload
				closeSession := false
				for _, p := range payloads {
					if p.Type == ikePayloadDelete && len(p.Body) >= 4 {
						proto := p.Body[0]
						spiSz := int(p.Body[1])
						cnt := int(binary.BigEndian.Uint16(p.Body[2:4]))
						if proto == ikeProtoIKE {
							closeSession = true
						} else if proto == ikeProtoESP && spiSz == 4 && cnt > 0 && len(p.Body) >= 4+4*cnt {
							var deletedSPIs []byte
							s.espMu.Lock()
							for i := 0; i < cnt; i++ {
								spi := binary.BigEndian.Uint32(p.Body[4+i*4 : 8+i*4])
								if s.prevEspIn != nil && s.prevEspIn.SPI == spi {
									s.prevEspIn = nil
								}
							}
							if s.espIn != nil {
								var b [4]byte
								binary.BigEndian.PutUint32(b[:], s.espIn.SPI)
								deletedSPIs = append(deletedSPIs, b[:]...)
							}
							s.espMu.Unlock()
							_ = deletedSPIs
							ackDeletes = append(ackDeletes, ikePayload{Type: ikePayloadDelete, Body: append([]byte(nil), p.Body...)})
						}
					}
				}
				ack, aErr := encryptIKEMessage(useKeys, useSpiI, useSpiR, ikeExchangeInformational, useKeys.InitFlag|ikeFlagResponse, dec.MsgID, ackDeletes)
				if aErr == nil {
					_ = s.sock.sendIKE(ack)
					s.lastOutboundNano.Store(time.Now().UnixNano())
				}
				if closeSession {
					s.Close()
					return
				}
			case ikeExchangeCreateChildSA:
				s.handleResponderCreateChildSA(dec.MsgID, useKeys, useSpiI, useSpiR, payloads)
			}
		}
	}
}

func (s *ikev2Session) handleResponderCreateChildSA(msgID uint32, useKeys *ikeSAKeys, useSpiI, useSpiR [8]byte, payloads []ikePayload) {
	if useKeys == nil {
		return
	}
	var nrPeer []byte
	var peerProps []ikeProposalSpec
	var peerPubDH []byte
	var peerDHGroup uint16
	var hasRekeyNotify bool

	for _, p := range payloads {
		switch p.Type {
		case ikePayloadNonce:
			nrPeer = p.Body
		case ikePayloadSA:
			if props, err := parseSAPayload(p.Body); err == nil && len(props) > 0 {
				peerProps = append(peerProps, props...)
			}
		case ikePayloadKE:
			if len(p.Body) > 4 {
				peerDHGroup = binary.BigEndian.Uint16(p.Body[0:2])
				peerPubDH = p.Body[4:]
			}
		case ikePayloadNotify:
			if len(p.Body) >= 4 && binary.BigEndian.Uint16(p.Body[2:4]) == ikeNotifyRekeySA {
				hasRekeyNotify = true
			}
		}
	}
	_ = hasRekeyNotify

	if len(peerProps) == 0 || len(nrPeer) == 0 {
		rej := []ikePayload{{Type: ikePayloadNotify, Body: buildNotifyPayload(0, nil, ikeNotifyNoProposalChosen, nil)}}
		if pkt, err := encryptIKEMessage(useKeys, useSpiI, useSpiR, ikeExchangeCreateChildSA, useKeys.InitFlag|ikeFlagResponse, msgID, rej); err == nil {
			_ = s.sock.sendIKE(pkt)
		}
		return
	}

	niLocal := make([]byte, 32)
	_, _ = rand.Read(niLocal)

	// Handle IKE_SA Rekey (ProtoID == ikeProtoIKE) seamlessly like strongSwan!
	if peerProps[0].ProtoID == ikeProtoIKE {
		var chosenIKE ikeCipherSuite
		var matchedIKEProp ikeProposalSpec
		foundIKE := false
		for _, prop := range peerProps {
			if prop.ProtoID != ikeProtoIKE || len(prop.SPI) != 8 {
				continue
			}
			if suite, ok := selectIKESuiteFromProposal(prop); ok {
				chosenIKE = suite
				matchedIKEProp = prop
				foundIKE = true
				break
			}
		}
		if !foundIKE {
			rej := []ikePayload{{Type: ikePayloadNotify, Body: buildNotifyPayload(0, nil, ikeNotifyNoProposalChosen, nil)}}
			if pkt, err := encryptIKEMessage(useKeys, useSpiI, useSpiR, ikeExchangeCreateChildSA, useKeys.InitFlag|ikeFlagResponse, msgID, rej); err == nil {
				_ = s.sock.sendIKE(pkt)
			}
			return
		}

		var newLocalIKESPI [8]byte
		_, _ = rand.Read(newLocalIKESPI[:])
		if binary.BigEndian.Uint64(newLocalIKESPI[:]) == 0 {
			newLocalIKESPI[0] = 3
		}
		var peerNewIKESPI [8]byte
		copy(peerNewIKESPI[:], matchedIKEProp.SPI[:8])

		var sharedDH []byte
		respPayloads := []ikePayload{
			{Type: ikePayloadSA, Body: marshalSAPayload([]ikeProposalSpec{buildChosenIKESAProposal(matchedIKEProp.Num, newLocalIKESPI[:], chosenIKE)})},
			{Type: ikePayloadNonce, Body: niLocal},
		}
		if peerDHGroup != 0 && len(peerPubDH) > 0 {
			if kp, kErr := generateIKEDHKeyPair(peerDHGroup); kErr == nil {
				if sec, sErr := kp.Secret(peerPubDH); sErr == nil {
					sharedDH = sec
					respPayloads = append(respPayloads, ikePayload{Type: ikePayloadKE, Body: buildKEPayload(peerDHGroup, kp.Pub)})
				}
			}
		}

		// Peer (responder) initiated this CREATE_CHILD_SA, so its SPI is initiator SPI of new IKE_SA
		newKeys, kErr := deriveRekeyedIKESAKeys(useKeys, chosenIKE, peerNewIKESPI, newLocalIKESPI, nrPeer, niLocal, sharedDH, true)
		if kErr != nil {
			return
		}
		pkt, err := encryptIKEMessage(useKeys, useSpiI, useSpiR, ikeExchangeCreateChildSA, useKeys.InitFlag|ikeFlagResponse, msgID, respPayloads)
		if err != nil {
			return
		}
		_ = s.sock.sendIKE(pkt)
		s.lastOutboundNano.Store(time.Now().UnixNano())

		s.keysMu.Lock()
		s.prevKeys = s.keys
		s.keys = newKeys
		s.spiI = peerNewIKESPI
		s.spiR = newLocalIKESPI
		s.keysMu.Unlock()
		s.nextID.Store(0)
		return
	}

	// Child SA Create / Rekey (ProtoID == ikeProtoESP)
	var eID, iID uint16
	var eLen int
	var pSPI uint32
	var matchedESPProp ikeProposalSpec
	foundESP := false
	for _, prop := range peerProps {
		if prop.ProtoID != ikeProtoESP {
			continue
		}
		if candE, candLen, candI, candSPI, ok := selectESPSuiteFromProposal(prop); ok {
			eID, eLen, iID, pSPI = candE, candLen, candI, candSPI
			matchedESPProp = prop
			foundESP = true
			break
		}
	}
	if !foundESP {
		rej := []ikePayload{{Type: ikePayloadNotify, Body: buildNotifyPayload(0, nil, ikeNotifyNoProposalChosen, nil)}}
		if pkt, err := encryptIKEMessage(useKeys, useSpiI, useSpiR, ikeExchangeCreateChildSA, useKeys.InitFlag|ikeFlagResponse, msgID, rej); err == nil {
			_ = s.sock.sendIKE(pkt)
		}
		return
	}

	var newLocalSPI [4]byte
	_, _ = rand.Read(newLocalSPI[:])
	if binary.BigEndian.Uint32(newLocalSPI[:]) == 0 {
		newLocalSPI[0] = 2
	}

	var sharedDH []byte
	chosenProp := buildChosenESPSAProposal(matchedESPProp.Num, newLocalSPI[:], eID, eLen, iID, matchedESPProp.Transforms)
	respPayloads := []ikePayload{
		{Type: ikePayloadSA, Body: marshalSAPayload([]ikeProposalSpec{chosenProp})},
		{Type: ikePayloadNonce, Body: niLocal},
	}
	if peerDHGroup != 0 && len(peerPubDH) > 0 {
		if kp, kErr := generateIKEDHKeyPair(peerDHGroup); kErr == nil {
			if sec, sErr := kp.Secret(peerPubDH); sErr == nil {
				sharedDH = sec
				respPayloads = append(respPayloads, ikePayload{Type: ikePayloadKE, Body: buildKEPayload(peerDHGroup, kp.Pub)})
			}
		}
	}
	respPayloads = append(respPayloads,
		ikePayload{Type: ikePayloadTSi, Body: buildTSAllIPv4Payload()},
		ikePayload{Type: ikePayloadTSr, Body: buildTSAllIPv4Payload()},
	)

	var seed bytes.Buffer
	if len(sharedDH) > 0 {
		seed.Write(sharedDH)
	}
	seed.Write(nrPeer) // Peer initiated this CREATE_CHILD_SA
	seed.Write(niLocal)

	isAEAD := eID == ikeEncrAESGCM16 || eID == ikeEncrChaCha20Poly1305
	encMatLen := eLen
	if isAEAD {
		encMatLen += 4
	}
	_, integKeyLen, _ := ikeIntegHashFunc(iID)
	if isAEAD {
		integKeyLen = 0
	}
	mat := ikePRFPlus(useKeys.Suite.PRFID, useKeys.SKd, seed.Bytes(), 2*(encMatLen+integKeyLen))
	off := 0
	take := func(n int) []byte {
		if n <= 0 {
			return nil
		}
		sl := mat[off : off+n]
		off += n
		return sl
	}
	// RFC 7296 §2.17: Initiator of CREATE_CHILD_SA (server) gets first half (our Inbound)!
	srvEnc := take(encMatLen)
	srvInt := take(integKeyLen)
	cliEnc := take(encMatLen)
	cliInt := take(integKeyLen)

	localSPIVal := binary.BigEndian.Uint32(newLocalSPI[:])
	newInSA, err1 := newESPSA(localSPIVal, eID, srvEnc, iID, srvInt)
	newOutSA, err2 := newESPSA(pSPI, eID, cliEnc, iID, cliInt)
	if err1 != nil || err2 != nil {
		return
	}

	pkt, err := encryptIKEMessage(useKeys, useSpiI, useSpiR, ikeExchangeCreateChildSA, useKeys.InitFlag|ikeFlagResponse, msgID, respPayloads)
	if err != nil {
		return
	}
	_ = s.sock.sendIKE(pkt)
	s.lastOutboundNano.Store(time.Now().UnixNano())

	s.espMu.Lock()
	s.prevEspIn = s.espIn
	s.espIn = newInSA
	s.espOut = newOutSA
	s.espMu.Unlock()
}

func (s *ikev2Session) keepaliveLoop() {
	defer func() { _ = recover() }()
	kaInterval := 12 * time.Second
	dpdCheckInterval := 12 * time.Second
	dpdIdleThreshold := 18 * time.Second
	if s.cfg.AntiThrottle {
		kaInterval = 5 * time.Second
		dpdCheckInterval = 9 * time.Second
		dpdIdleThreshold = 12 * time.Second
	}
	ka := time.NewTicker(kaInterval)
	dpd := time.NewTicker(dpdCheckInterval)
	defer ka.Stop()
	defer dpd.Stop()
	missedDPD := 0
	for {
		select {
		case <-s.closeCh:
			return
		case <-ka.C:
			s.sock.sendKeepalive()
		case <-dpd.C:
			nowNano := time.Now().UnixNano()
			lastIn := s.lastInboundNano.Load()
			// strongSwan-style DPD: if inbound traffic/ESP/IKE arrived recently, link is healthy!
			if lastIn > 0 && nowNano-lastIn < int64(dpdIdleThreshold) {
				missedDPD = 0
				continue
			}
			missedDPD++
			if missedDPD >= 3 && nowNano-s.lastDpdAckNano.Load() > int64(3*dpdCheckInterval) {
				s.dpdDead.Store(true)
			}
			keys, _, spiI, spiR := s.currentKeysSnapshot()
			if keys != nil {
				mID := s.nextID.Add(1)
				if pkt, err := encryptIKEMessage(keys, spiI, spiR, ikeExchangeInformational, keys.InitFlag, mID, nil); err == nil {
					_ = s.sock.sendIKE(pkt)
					s.lastOutboundNano.Store(nowNano)
				}
			}
		}
	}
}

func probeIkev2NetstackData(ctx context.Context, tnet *netstack.Net) (int64, error) {
	if tnet == nil {
		return -1, errors.New("nil ikev2 netstack")
	}
	targets := []struct {
		addr string
		req  string
	}{
		{"1.1.1.1:80", "GET /cdn-cgi/trace HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n"},
		{"cp.cloudflare.com:80", "GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n"},
		{"www.gstatic.com:80", "GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n"},
	}
	var lastErr error
	for _, tgt := range targets {
		if ctx.Err() != nil {
			break
		}
		start := time.Now()
		c, err := tnet.DialContext(ctx, "tcp", tgt.addr)
		if err != nil {
			lastErr = err
			continue
		}
		dl, hasDL := ctx.Deadline()
		if hasDL {
			_ = c.SetDeadline(dl)
		} else {
			_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		}
		_, wErr := io.WriteString(c, tgt.req)
		if wErr != nil {
			_ = c.Close()
			lastErr = wErr
			continue
		}
		buf := make([]byte, 256)
		n, rErr := c.Read(buf)
		_ = c.Close()
		if n > 0 && strings.Contains(string(buf[:n]), "HTTP/") {
			ms := time.Since(start).Milliseconds()
			if ms < 1 {
				ms = 1
			}
			return ms, nil
		}
		if rErr != nil {
			lastErr = rErr
		} else {
			lastErr = errors.New("empty HTTP response inside IKEv2 tunnel")
		}
	}
	if lastErr == nil {
		lastErr = errors.New("ikev2 data probe failed")
	}
	return -1, lastErr
}

// ---------- Engine Integration & Aether Chaining ----------

func parseIkev2ConfigFromProfile(prof ClientProfile) (ikev2ClientConfig, error) {
	host := strings.TrimSpace(prof.Ikev2Host)
	port := prof.Ikev2Port
	if host == "" && strings.TrimSpace(prof.Endpoint) != "" {
		if h, pStr, err := net.SplitHostPort(strings.TrimSpace(prof.Endpoint)); err == nil {
			host = strings.Trim(h, "[]")
			if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 {
				port = p
			}
		} else {
			host = strings.TrimSpace(prof.Endpoint)
		}
	}
	if port <= 0 || port > 65535 {
		port = 4500
	}
	user := strings.TrimSpace(prof.Ikev2User)
	if user == "" {
		user = strings.TrimSpace(prof.ProxyUuid)
	}
	pass := prof.Ikev2Pass
	if pass == "" {
		pass = prof.ProxyPassword
	}
	if pass == "" {
		pass = prof.SharedSecret
	}
	srvID := strings.TrimSpace(prof.Ikev2ServerIdentity)
	if srvID == "" && strings.TrimSpace(prof.Ikev2Host) == "" {
		srvID = strings.TrimSpace(prof.Sni)
	}
	if host == "" || user == "" || pass == "" {
		return ikev2ClientConfig{}, errors.New("مشخصات سرور، نام کاربری یا رمز عبور IKEv2 ناقص است")
	}
	viaAether := prof.isIkev2ViaAether()
	autoCA := prof.isIkev2AutoCA()
	regLower := strings.ToLower(strings.TrimSpace(prof.Regime))
	flowRotate := regLower == "flow-rotate" || regLower == "anti-throttle"
	// strongSwan-safe PMTU values prevent carrier IP fragmentation stalls after TCP windows open
	mtu := 1260
	maxWireIKE := 1160
	if viaAether {
		mtu = 1140
		maxWireIKE = 1080
	}
	if flowRotate {
		if viaAether {
			mtu = 1120
		} else {
			mtu = 1220
		}
		maxWireIKE = 1060
	}
	return ikev2ClientConfig{
		Host:           host,
		Port:           port,
		ServerIdentity: srvID,
		Username:       user,
		Password:       pass,
		ViaAether:      viaAether,
		AutoCA:         autoCA,
		CaHashes:       parseIkev2CaHashesHex(prof.Ikev2CaHashesHex),
		MTU:            mtu,
		MaxWireIKE:     maxWireIKE,
		AntiThrottle:   flowRotate,
		FlowRotate:     flowRotate,
	}, nil
}

func selectAutoIkev2NetworkPlan(edgeReachable bool, viaAether bool, deepScan bool) (aetherSubRegime string, altPorts []int, fragLimits []int) {
	if deepScan {
		aetherSubRegime = "severe"
	} else if edgeReachable {
		aetherSubRegime = "normal"
	} else {
		aetherSubRegime = "auto"
	}
	altPorts = []int{4500, 500}
	if viaAether {
		fragLimits = []int{1220, 1080, 920}
	} else if edgeReachable {
		fragLimits = []int{1320, 1180, 980}
	} else {
		fragLimits = []int{1080, 920, 780}
	}
	return aetherSubRegime, altPorts, fragLimits
}

func probeIkev2AutoEdgeQuick(timeout time.Duration) bool {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.Dial("tcp", "162.159.198.111:443")
	if err != nil {
		conn, err = dialer.Dial("tcp", "1.1.1.1:443")
		if err != nil {
			return false
		}
	}
	_ = conn.Close()
	return true
}

func (e *Engine) startAetherUpstreamForIkev2(deadline time.Time) (*Engine, *netstack.Net, error) {
	return e.startAetherUpstreamForIkev2WithRegime(deadline, "")
}

func (e *Engine) startAetherUpstreamForIkev2WithRegime(deadline time.Time, overrideAetherRegime string) (*Engine, *netstack.Net, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, fmt.Errorf("aether local listener failed: %w", err)
	}
	ap, err := netip.ParseAddrPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		return nil, nil, err
	}

	childTimeout := int(time.Until(deadline).Seconds())
	if childTimeout < 20 {
		childTimeout = 20
	}
	if childTimeout > 180 {
		childTimeout = 180
	}

	childProf := e.profile
	childProf.Mode = "aether"
	if strings.TrimSpace(overrideAetherRegime) != "" {
		childProf.Regime = strings.TrimSpace(overrideAetherRegime)
	} else {
		childProf.Regime = mapPsiphonRegimeToAether(e.profile.Regime, e.profile.WarpDeepScan)
	}
	childProf.LocalSocksAddr = ap.String()
	childProf.DomesticSuffixes = nil
	if childProf.WarpJunkCount < 0 || childProf.WarpJunkCount > 12 {
		childProf.WarpJunkCount = 4
	}

	child := &Engine{
		profile:            childProf,
		timeoutSec:         childTimeout,
		aead:               e.aead,
		httpClient:         e.httpClient,
		listener:           ln,
		isChildUpstream:    true,
		stopCh:             make(chan struct{}),
		mciDialTracker:     newMciDialGuard(),
		psiphonDialTracker: newMciDialGuard(),
		mciStallSig:        make(chan struct{}, 8),
	}
	child.tunFd.Store(-1)
	child.activeWarpEP.Store("")
	child.activeCountry.Store("")
	child.lastError.Store("")
	child.connectState.Store("connecting")
	child.activeTransport.Store("در حال آماده‌سازی هسته Aether...")
	child.running.Store(true)

	e.mu.Lock()
	if !e.running.Load() {
		e.mu.Unlock()
		child.Stop()
		return nil, nil, errors.New("parent engine stopped")
	}
	oldUpstream := e.aetherUpstream
	e.aetherUpstream = child
	e.mu.Unlock()
	if oldUpstream != nil {
		oldUpstream.Stop()
	}

	e.activeTransport.Store("مرحله ۱/۲ (Aether ← IKEv2): در حال اتصال اولیه به هسته Aether...")
	go child.serveSocksLoopOn(ln, false)
	go child.startWarpSession()

	for e.running.Load() && time.Now().Before(deadline) {
		cState, _ := child.connectState.Load().(string)
		if cState == "connected" && child.warpReady.Load() {
			wgN := child.getActiveMciWgNet()
			if wgN == nil {
				wgN = child.getWgNet()
			}
			if wgN != nil {
				return child, wgN, nil
			}
		}
		if cState == "failed" {
			errTxt, _ := child.lastError.Load().(string)
			if errTxt == "" {
				errTxt = "Aether نتوانست به کلودفلر متصل شود"
			}
			e.mu.Lock()
			if e.aetherUpstream == child {
				e.aetherUpstream = nil
			}
			e.mu.Unlock()
			child.Stop()
			return nil, nil, errors.New(errTxt)
		}
		if tr, _ := child.activeTransport.Load().(string); strings.TrimSpace(tr) != "" {
			e.activeTransport.Store("مرحله ۱/۲ (Aether): " + tr)
		}
		select {
		case <-e.stopCh:
			e.mu.Lock()
			if e.aetherUpstream == child {
				e.aetherUpstream = nil
			}
			e.mu.Unlock()
			child.Stop()
			return nil, nil, errors.New("اتصال توسط کاربر لغو شد")
		case <-time.After(220 * time.Millisecond):
		}
	}

	e.mu.Lock()
	if e.aetherUpstream == child {
		e.aetherUpstream = nil
	}
	e.mu.Unlock()
	child.Stop()
	return nil, nil, fmt.Errorf("تایم‌اوت مرحله اول Aether پس از %d ثانیه", childTimeout)
}

func (e *Engine) getIkev2Sess() *ikev2Session {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.ikev2Sess
}

func (e *Engine) startIkev2Session() {
	defer func() { _ = recover() }()
	cfg, cfgErr := parseIkev2ConfigFromProfile(e.profile)
	if cfgErr != nil {
		e.markFailed(cfgErr.Error(), "خطای پیکربندی IKEv2")
		return
	}
	deadline := time.Now().Add(time.Duration(e.timeoutSec) * time.Second)

	isAutoRegime := strings.EqualFold(strings.TrimSpace(e.profile.Regime), "auto")
	regLower := strings.ToLower(strings.TrimSpace(e.profile.Regime))
	isFlowRotate := regLower == "flow-rotate" || regLower == "anti-throttle"
	aetherOverride := ""
	var autoFragLimits []int
	var autoAltPorts []int
	if isFlowRotate {
		cfg.AntiThrottle = true
		cfg.FlowRotate = true
		if cfg.ViaAether {
			aetherOverride = "masque"
			e.activeTransport.Store("چرخشی ضدتراتل IKEv2: تثبیت کانال تازه Aether...")
		} else {
			e.activeTransport.Store("چرخشی ضدتراتل IKEv2: برقراری سشن تازه ضدافت سرعت...")
		}
	} else if isAutoRegime {
		e.activeTransport.Store("خودکار IKEv2: تشخیص وضعیت شبکه و انتخاب بهترین مسیر...")
		edgeOk := probeIkev2AutoEdgeQuick(1500 * time.Millisecond)
		aetherOverride, autoAltPorts, autoFragLimits = selectAutoIkev2NetworkPlan(edgeOk, cfg.ViaAether, e.profile.WarpDeepScan)
	}

	var aetherNet *netstack.Net
	if cfg.ViaAether {
		_, wgN, aErr := e.startAetherUpstreamForIkev2WithRegime(deadline, aetherOverride)
		if aErr != nil {
			if e.running.Load() {
				e.markFailed(
					"اتصال مرحله اول (Aether) برقرار نشد: "+aErr.Error()+" (می‌توانید در بخش کانفیگ IKEv2 گزینه Aether to IKEv2 را خاموش کنید)",
					"خطای مرحله اول Aether",
				)
			}
			return
		}
		aetherNet = wgN
		e.activeTransport.Store("مرحله ۲/۲: Aether متصل شد · در حال برقراری تونل IKEv2...")
	} else {
		e.activeTransport.Store(fmt.Sprintf("IKEv2 EAP: در حال اتصال به %s:%d...", cfg.Host, cfg.Port))
	}

	var lastErr error
	for attempt := 0; attempt < 3 && e.running.Load() && time.Now().Before(deadline); attempt++ {
		attemptCfg := cfg
		if isAutoRegime {
			if attempt < len(autoFragLimits) {
				attemptCfg.MaxWireIKE = autoFragLimits[attempt]
			}
			if attempt == 2 && len(autoAltPorts) > 0 {
				for _, p := range autoAltPorts {
					if p != cfg.Port {
						attemptCfg.Port = p
						break
					}
				}
			}
		}

		if attemptCfg.ViaAether {
			e.activeTransport.Store(fmt.Sprintf("Aether ← IKEv2: احراز هویت با سرور %s:%d...", attemptCfg.Host, attemptCfg.Port))
		} else {
			e.activeTransport.Store(fmt.Sprintf("IKEv2 EAP (%s:%d): احراز هویت و تبادل کلید...", attemptCfg.Host, attemptCfg.Port))
		}
		stepCtx, cancel := context.WithDeadline(context.Background(), deadline)
		go func() {
			select {
			case <-e.stopCh:
				cancel()
			case <-stepCtx.Done():
			}
		}()
		sess, err := dialAndHandshakeIkev2(stepCtx, attemptCfg, aetherNet)
		if err != nil {
			cancel()
			lastErr = err
			select {
			case <-e.stopCh:
				return
			case <-time.After(700 * time.Millisecond):
			}
			continue
		}

		if attemptCfg.ViaAether {
			e.activeTransport.Store("Aether ← IKEv2: تست واقعی تبادل داده...")
		} else {
			e.activeTransport.Store("IKEv2 EAP: تست واقعی تبادل داده از تونل ESP...")
		}
		probeCtx, probeCancel := context.WithTimeout(stepCtx, 7*time.Second)
		_, pErr := probeIkev2NetstackData(probeCtx, sess.tnet)
		probeCancel()
		cancel()

		if pErr != nil {
			sess.Close()
			lastErr = fmt.Errorf("تونل IKEv2 برقرار شد اما دیتایی عبور نکرد: %w", pErr)
			select {
			case <-e.stopCh:
				return
			case <-time.After(700 * time.Millisecond):
			}
			continue
		}

		e.mu.Lock()
		if !e.running.Load() {
			e.mu.Unlock()
			sess.Close()
			return
		}
		old := e.ikev2Sess
		e.ikev2Sess = sess
		e.mu.Unlock()
		if old != nil {
			old.Close()
		}

		if attemptCfg.ViaAether {
			if isFlowRotate {
				e.markConnected("Aether ← IKEv2 چرخشی ضدتراتل متصل", false)
			} else if isAutoRegime {
				e.markConnected("Aether ← IKEv2 خودکار متصل", false)
			} else {
				e.markConnected("Aether ← IKEv2 متصل", false)
			}
		} else {
			if isFlowRotate {
				e.markConnected("IKEv2 چرخشی ضدتراتل متصل", false)
			} else if isAutoRegime {
				e.markConnected("IKEv2 خودکار متصل", false)
			} else {
				e.markConnected("IKEv2 EAP متصل", false)
			}
		}
		go e.monitorIkev2Session(sess, attemptCfg, aetherNet)
		return
	}

	if e.running.Load() {
		msg := "اتصال IKEv2 برقرار نشد."
		if lastErr != nil {
			msg = lastErr.Error()
		}
		e.markFailed(msg, "خطای اتصال IKEv2")
	}
}

const (
	ikev2FlowRotateMaxAge    = 12 * time.Minute
	ikev2FlowRotateMinGap    = 45 * time.Second
	ikev2FlowRotateRttFactor = 3.5
	ikev2FlowRotateRttFloor  = int64(450)
)

func ikev2AlternatePort(port int) int {
	if port == 4500 {
		return 500
	}
	return 4500
}

func shouldTriggerIkev2FlowRotate(sessionAge, sinceLastRotate time.Duration, baselineRttMs, curRttMs int64, deltaUp, deltaDown int64, peakDownBytes int64) (bool, string) {
	if sinceLastRotate < ikev2FlowRotateMinGap {
		return false, ""
	}
	if sessionAge >= ikev2FlowRotateMaxAge {
		return true, "preventive"
	}
	if baselineRttMs > 0 && curRttMs >= ikev2FlowRotateRttFloor && float64(curRttMs) >= float64(baselineRttMs)*ikev2FlowRotateRttFactor {
		return true, "rtt-spike"
	}
	if peakDownBytes >= 400*1024 && deltaUp >= 24*1024 && deltaDown < 16*1024 {
		return true, "speed-drop"
	}
	return false, ""
}

// monitorIkev2Session maintains strongSwan-grade long-session health across ALL IKEv2 regimes.
// In flow-rotate mode it also defeats 20-30 min ISP UDP flow throttling by proactively rotating
// to a fresh ephemeral UDP source port + new IKE_SA/ESP SPIs (make-before-break, zero downtime)
// and automatically recovering whenever upload/download speed degrades or latency spikes.
func (e *Engine) monitorIkev2Session(initialSess *ikev2Session, baseCfg ikev2ClientConfig, aetherNet *netstack.Net) {
	defer func() { _ = recover() }()
	current := initialSess
	stallStrikes := 0
	rttDegradeStrikes := 0
	rotateCount := 0
	sessionStartedAt := time.Now()
	lastRotateAt := sessionStartedAt
	lastUp := e.bytesUp.Load()
	lastDown := e.bytesDown.Load()
	var peakDownDelta int64
	var baselineRttMs int64
	var lastProbeAt time.Time

	checkEvery := 16 * time.Second
	if baseCfg.FlowRotate || baseCfg.AntiThrottle {
		checkEvery = 10 * time.Second
		pCtx, pCancel := context.WithTimeout(context.Background(), 5*time.Second)
		if rtt, pErr := probeIkev2NetstackData(pCtx, current.tnet); pErr == nil && rtt > 0 {
			baselineRttMs = rtt
		}
		pCancel()
		lastProbeAt = time.Now()
	}
	ticker := time.NewTicker(checkEvery)
	defer ticker.Stop()

	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
		}
		if !e.running.Load() || e.stopping.Load() || e.getIkev2Sess() != current {
			return
		}

		now := time.Now()
		curUp := e.bytesUp.Load()
		curDown := e.bytesDown.Load()
		deltaUp := curUp - lastUp
		deltaDown := curDown - lastDown
		lastUp = curUp
		lastDown = curDown
		if deltaDown > peakDownDelta {
			peakDownDelta = deltaDown
		}

		forceRotate := false
		rotateReason := ""

		if current.closed.Load() || current.dpdDead.Load() {
			stallStrikes += 2
			rotateReason = "dead"
		} else if deltaUp > 24*1024 && deltaDown < 1024 {
			// Active upload with nearly zero downlink — verify with fast netstack probe
			probeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			rtt, err := probeIkev2NetstackData(probeCtx, current.tnet)
			cancel()
			lastProbeAt = now
			if err != nil {
				stallStrikes++
				rotateReason = "stall"
			} else {
				stallStrikes = 0
				if baseCfg.FlowRotate && baselineRttMs > 0 && rtt >= ikev2FlowRotateRttFloor && float64(rtt) >= float64(baselineRttMs)*ikev2FlowRotateRttFactor {
					rttDegradeStrikes++
					if rttDegradeStrikes >= 2 {
						forceRotate = true
						rotateReason = "rtt-spike"
					}
				} else {
					rttDegradeStrikes = 0
				}
			}
		} else if baseCfg.FlowRotate && now.Sub(sessionStartedAt) >= ikev2FlowRotateMaxAge && now.Sub(lastRotateAt) >= ikev2FlowRotateMinGap {
			forceRotate = true
			rotateReason = "preventive"
		} else if baseCfg.FlowRotate && now.Sub(lastProbeAt) >= 45*time.Second && (deltaUp+deltaDown) >= 16*1024 {
			probeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			rtt, err := probeIkev2NetstackData(probeCtx, current.tnet)
			cancel()
			lastProbeAt = now
			if err != nil {
				stallStrikes++
				rotateReason = "probe-fail"
			} else {
				stallStrikes = 0
				if baselineRttMs == 0 || rtt < baselineRttMs {
					baselineRttMs = rtt
				}
				if hit, reason := shouldTriggerIkev2FlowRotate(now.Sub(sessionStartedAt), now.Sub(lastRotateAt), baselineRttMs, rtt, deltaUp, deltaDown, peakDownDelta); hit {
					rttDegradeStrikes++
					if rttDegradeStrikes >= 2 {
						forceRotate = true
						rotateReason = reason
					}
				} else {
					rttDegradeStrikes = 0
				}
			}
		} else if baseCfg.FlowRotate {
			if hit, reason := shouldTriggerIkev2FlowRotate(now.Sub(sessionStartedAt), now.Sub(lastRotateAt), 0, 0, deltaUp, deltaDown, peakDownDelta); hit && reason == "speed-drop" {
				probeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_, err := probeIkev2NetstackData(probeCtx, current.tnet)
				cancel()
				lastProbeAt = now
				if err != nil {
					stallStrikes++
					rotateReason = "speed-drop"
				} else {
					stallStrikes = 0
				}
			} else {
				stallStrikes = 0
			}
		} else {
			stallStrikes = 0
		}

		if !forceRotate && stallStrikes < 2 {
			continue
		}
		stallStrikes = 0
		rttDegradeStrikes = 0
		lastRotateAt = now

		if baseCfg.FlowRotate {
			e.activeTransport.Store(fmt.Sprintf("چرخشی ضدتراتل IKEv2: تازه‌سازی هوشمند سشن (#%d) با پورت جدید...", rotateCount+1))
		}

		// Make-before-break: try primary port first (fresh ephemeral source port + fresh SPIs),
		// and on recovery from degradation/stall fall back to alternate port (4500 <-> 500).
		portOrder := []int{baseCfg.Port}
		if baseCfg.FlowRotate && rotateReason != "preventive" {
			if alt := ikev2AlternatePort(baseCfg.Port); alt != baseCfg.Port {
				portOrder = append(portOrder, alt)
			}
		}

		var freshSess *ikev2Session
		var freshRtt int64
		for _, tryPort := range portOrder {
			if !e.running.Load() || e.stopping.Load() {
				return
			}
			reCfg := baseCfg
			reCfg.Port = tryPort
			dialCtx, dialCancel := context.WithTimeout(context.Background(), 15*time.Second)
			cand, err := dialAndHandshakeIkev2(dialCtx, reCfg, aetherNet)
			if err != nil {
				dialCancel()
				continue
			}
			pCtx, pCancel := context.WithTimeout(dialCtx, 6*time.Second)
			rtt, pErr := probeIkev2NetstackData(pCtx, cand.tnet)
			pCancel()
			dialCancel()
			if pErr != nil {
				cand.Close()
				continue
			}
			freshSess = cand
			freshRtt = rtt
			break
		}

		if freshSess == nil {
			continue
		}

		e.mu.Lock()
		if !e.running.Load() || e.ikev2Sess != current {
			e.mu.Unlock()
			freshSess.Close()
			return
		}
		e.ikev2Sess = freshSess
		e.mu.Unlock()
		oldSess := current
		current = freshSess
		sessionStartedAt = time.Now()
		rotateCount++
		if freshRtt > 0 && (baselineRttMs == 0 || rotateReason == "preventive" || freshRtt < baselineRttMs) {
			baselineRttMs = freshRtt
		}
		if baseCfg.FlowRotate {
			if baseCfg.ViaAether {
				e.activeTransport.Store(fmt.Sprintf("Aether ← IKEv2 چرخشی ضدتراتل متصل (تازه‌سازی #%d)", rotateCount))
			} else {
				e.activeTransport.Store(fmt.Sprintf("IKEv2 چرخشی ضدتراتل متصل (تازه‌سازی #%d)", rotateCount))
			}
		}
		go func(s *ikev2Session) {
			// Keep old session briefly so in-flight packets finish cleanly before closing.
			time.Sleep(2500 * time.Millisecond)
			s.Close()
		}(oldSess)
	}
}

func (e *Engine) handleIkev2Stream(conn net.Conn, targetAddr string) {
	sess := e.getIkev2Sess()
	if sess == nil || sess.tnet == nil || sess.closed.Load() {
		replySocks5Outcome(conn, 0x05)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	remote, err := sess.tnet.DialContext(ctx, "tcp", targetAddr)
	cancel()
	if err != nil {
		replySocks5Outcome(conn, 0x04)
		return
	}
	defer remote.Close()
	replySocks5Outcome(conn, 0x00)
	if fErr := flushPeekedToRemote(conn, remote); fErr != nil {
		return
	}
	e.pipeBidirectional(conn, remote)
}

func (e *Engine) handleIkev2UDP(udpConn *net.UDPConn, clientAddr *net.UDPAddr, hdr, payload []byte, host string, port int) bool {
	sess := e.getIkev2Sess()
	if sess == nil || sess.tnet == nil || sess.closed.Load() {
		return false
	}
	targetHost := host
	var prefDns []string
	if port == 53 && len(payload) > 0 {
		prefDns, _ = e.preferredCustomDnsIPsForQuery(payload)
		if len(prefDns) > 0 {
			targetHost = prefDns[0]
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	wgUDP, err := sess.tnet.DialContext(ctx, "udp", net.JoinHostPort(targetHost, strconv.Itoa(port)))
	cancel()
	if err == nil {
		_ = wgUDP.SetDeadline(time.Now().Add(3500 * time.Millisecond))
		_, wErr := wgUDP.Write(payload)
		if wErr == nil {
			rbuf := make([]byte, 4096)
			rn, rErr := wgUDP.Read(rbuf)
			_ = wgUDP.Close()
			if rErr == nil && rn > 0 {
				e.bytesDown.Add(int64(rn))
				out := append(append([]byte(nil), hdr...), rbuf[:rn]...)
				_, _ = udpConn.WriteToUDP(out, clientAddr)
				return true
			}
		} else {
			_ = wgUDP.Close()
		}
	}

	// DNS-over-TCP fallback inside IKEv2 tunnel if UDP:53 times out or is blocked upstream
	if port == 53 && len(payload) > 0 {
		tcpTargets := []string{net.JoinHostPort(targetHost, "53"), "1.1.1.1:53", "8.8.8.8:53"}
		if len(prefDns) > 0 {
			var prefTcp []string
			for _, ip := range prefDns {
				prefTcp = append(prefTcp, net.JoinHostPort(ip, "53"))
			}
			tcpTargets = appendUniqueStrings(prefTcp, tcpTargets)
		}
		for _, tgt := range tcpTargets {
			tCtx, tCancel := context.WithTimeout(context.Background(), 4*time.Second)
			tc, tErr := sess.tnet.DialContext(tCtx, "tcp", tgt)
			tCancel()
			if tErr != nil {
				continue
			}
			_ = tc.SetDeadline(time.Now().Add(4 * time.Second))
			var lenPrefix [2]byte
			binary.BigEndian.PutUint16(lenPrefix[:], uint16(len(payload)))
			pkt := make([]byte, 2+len(payload))
			copy(pkt[:2], lenPrefix[:])
			copy(pkt[2:], payload)
			if _, wErr := tc.Write(pkt); wErr != nil {
				_ = tc.Close()
				continue
			}
			var respLenBuf [2]byte
			if _, rErr := io.ReadFull(tc, respLenBuf[:]); rErr != nil {
				_ = tc.Close()
				continue
			}
			respLen := int(binary.BigEndian.Uint16(respLenBuf[:]))
			if respLen <= 0 || respLen > 4096 {
				_ = tc.Close()
				continue
			}
			rbuf := make([]byte, respLen)
			if _, rErr := io.ReadFull(tc, rbuf); rErr != nil {
				_ = tc.Close()
				continue
			}
			_ = tc.Close()
			e.bytesDown.Add(int64(respLen))
			out := append(append([]byte(nil), hdr...), rbuf...)
			_, _ = udpConn.WriteToUDP(out, clientAddr)
			return true
		}
	}
	return false
}

// ---------- Shared Real Delay Tester for IKEv2 Multi-Server ----------

var sharedIkev2DelayPool = struct {
	mu      sync.Mutex
	refs    int
	eng     *Engine
	wgNet   *netstack.Net
	stopTmr *time.Timer
}{}

func acquireIkev2DelayAether(prof ClientProfile, ctx context.Context) (*netstack.Net, func(), error) {
	sharedIkev2DelayPool.mu.Lock()
	if sharedIkev2DelayPool.stopTmr != nil {
		sharedIkev2DelayPool.stopTmr.Stop()
		sharedIkev2DelayPool.stopTmr = nil
	}
	if sharedIkev2DelayPool.eng != nil && sharedIkev2DelayPool.wgNet != nil && sharedIkev2DelayPool.eng.running.Load() {
		wgN := sharedIkev2DelayPool.wgNet
		sharedIkev2DelayPool.refs++
		sharedIkev2DelayPool.mu.Unlock()
		return wgN, releaseIkev2DelayAether, nil
	}
	sharedIkev2DelayPool.mu.Unlock()

	// Spin up one shared lightweight Aether upstream outside lock
	deadline := time.Now().Add(25 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	parent := &Engine{
		profile: prof,
		stopCh:  make(chan struct{}),
	}
	parent.running.Store(true)
	aead, _ := DeriveAEAD("ramer-delay-probe")
	parent.aead = aead
	parent.httpClient = newFragmentedHTTPClient(5)
	child, wgN, err := parent.startAetherUpstreamForIkev2(deadline)
	if err != nil {
		return nil, func() {}, err
	}

	sharedIkev2DelayPool.mu.Lock()
	if sharedIkev2DelayPool.eng != nil && sharedIkev2DelayPool.wgNet != nil && sharedIkev2DelayPool.eng.running.Load() {
		sharedIkev2DelayPool.refs++
		existing := sharedIkev2DelayPool.wgNet
		sharedIkev2DelayPool.mu.Unlock()
		child.Stop()
		return existing, releaseIkev2DelayAether, nil
	}
	sharedIkev2DelayPool.eng = child
	sharedIkev2DelayPool.wgNet = wgN
	sharedIkev2DelayPool.refs = 1
	sharedIkev2DelayPool.mu.Unlock()
	return wgN, releaseIkev2DelayAether, nil
}

func releaseIkev2DelayAether() {
	sharedIkev2DelayPool.mu.Lock()
	if sharedIkev2DelayPool.refs > 0 {
		sharedIkev2DelayPool.refs--
	}
	if sharedIkev2DelayPool.refs == 0 && sharedIkev2DelayPool.eng != nil {
		if sharedIkev2DelayPool.stopTmr != nil {
			sharedIkev2DelayPool.stopTmr.Stop()
		}
		sharedIkev2DelayPool.stopTmr = time.AfterFunc(4*time.Second, func() {
			sharedIkev2DelayPool.mu.Lock()
			defer sharedIkev2DelayPool.mu.Unlock()
			if sharedIkev2DelayPool.refs == 0 && sharedIkev2DelayPool.eng != nil {
				eng := sharedIkev2DelayPool.eng
				sharedIkev2DelayPool.eng = nil
				sharedIkev2DelayPool.wgNet = nil
				go eng.Stop()
			}
		})
	}
	sharedIkev2DelayPool.mu.Unlock()
}

func testIkev2DelayJSON(profileJSON string) string {
	type delayResp struct {
		Ok      bool   `json:"ok"`
		DelayMs int64  `json:"delay_ms"`
		Error   string `json:"error"`
	}
	encodeResp := func(ok bool, ms int64, errStr string) string {
		b, _ := json.Marshal(delayResp{Ok: ok, DelayMs: ms, Error: errStr})
		return string(b)
	}

	var prof ClientProfile
	if err := json.Unmarshal([]byte(profileJSON), &prof); err != nil {
		return encodeResp(false, -1, "invalid ikev2 delay profile")
	}
	cfg, err := parseIkev2ConfigFromProfile(prof)
	if err != nil {
		return encodeResp(false, -1, err.Error())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()

	var aetherNet *netstack.Net
	release := func() {}
	if cfg.ViaAether {
		// Reuse active tunnel's Aether upstream if already running!
		activeMu.Lock()
		act := activeEngine
		activeMu.Unlock()
		if act != nil && act.running.Load() {
			act.mu.Lock()
			up := act.aetherUpstream
			act.mu.Unlock()
			if up != nil && up.running.Load() {
				aetherNet = up.getActiveMciWgNet()
				if aetherNet == nil {
					aetherNet = up.getWgNet()
				}
			}
			if aetherNet == nil && isAetherMode(act.profile.Mode) {
				aetherNet = act.getActiveMciWgNet()
				if aetherNet == nil {
					aetherNet = act.getWgNet()
				}
			}
		}
		if aetherNet == nil {
			wgN, rel, aErr := acquireIkev2DelayAether(prof, ctx)
			if aErr != nil {
				return encodeResp(false, -1, aErr.Error())
			}
			aetherNet = wgN
			release = rel
		}
	}
	defer release()

	sess, err := dialAndHandshakeIkev2(ctx, cfg, aetherNet)
	if err != nil {
		return encodeResp(false, -1, err.Error())
	}
	defer sess.Close()

	probeCtx, probeCancel := context.WithTimeout(ctx, 7*time.Second)
	defer probeCancel()
	ms, pErr := probeIkev2NetstackData(probeCtx, sess.tnet)
	if pErr != nil {
		return encodeResp(false, -1, pErr.Error())
	}
	return encodeResp(true, ms, "")
}
