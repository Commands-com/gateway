package gateway

import (
	"errors"
	"fmt"
	"strings"

	"oss-commands-gateway/internal/gatewaycrypto"
)

const (
	pqHandshakeVersion      = 2
	pqHandshakeHashBytes    = 64
	pqHandshakeSuite        = "mlkem768-mldsa65-ed25519-aes256gcm-v2"
	pqIdentityAlgorithm     = "ml-dsa-65"
	mlkem768PublicKeyBytes  = 1184
	mlkem768CiphertextBytes = 1088
	mldsa65PublicKeyBytes   = 1952
	mldsa65SignatureBytes   = 3309
	pqIdentityTokenPrefix   = "handshake-v2:"
)

var errHandshakeSignature = errors.New("signature verification failed")

// Missing protocol_version is v1 only. Explicit malformed/unknown versions or
// suites never select the compatibility protocol.
func parseHandshakeProtocol(body map[string]any) (int, string, error) {
	version := 1
	if value, exists := body["protocol_version"]; exists {
		number, ok := value.(float64)
		if !ok || (number != 1 && number != pqHandshakeVersion) {
			// Direct internal callers use int; HTTP/WebSocket JSON uses float64.
			integer, integerOK := value.(int)
			if !integerOK || (integer != 1 && integer != pqHandshakeVersion) {
				return 0, "", errors.New("unsupported handshake protocol_version")
			}
			version = integer
		} else {
			version = int(number)
		}
	}
	suite, hasSuite := body["crypto_suite"]
	if version == pqHandshakeVersion {
		if suite != pqHandshakeSuite {
			return 0, "", errors.New("unsupported handshake crypto_suite")
		}
		return version, pqHandshakeSuite, nil
	}
	if hasSuite {
		return 0, "", errors.New("crypto_suite requires handshake protocol_version 2")
	}
	for _, key := range []string{"agent_kem_ciphertext", "agent_pq_identity_signature"} {
		if _, exists := body[key]; exists {
			return 0, "", errors.New("post-quantum fields require handshake protocol_version 2")
		}
	}
	return 1, "", nil
}

func handshakeVersion(state *sessionState) int {
	if state.ProtocolVersion == 0 {
		return 1
	}
	return state.ProtocolVersion
}

func appendHandshakeProtocol(frame map[string]any, state *sessionState) {
	if handshakeVersion(state) == pqHandshakeVersion {
		frame["protocol_version"] = pqHandshakeVersion
		frame["crypto_suite"] = state.CryptoSuite
	}
}

func validPQIdentity(device deviceRecord) bool {
	return validateCanonicalBase64Size(device.IdentityKey, handshakePublicKeyBytes) == nil &&
		device.PQIdentityAlgorithm == pqIdentityAlgorithm &&
		validateCanonicalBase64Size(device.PQIdentityKey, mldsa65PublicKeyBytes) == nil
}

// Internal CAS token only. Base64 public keys cannot contain ':'. Both keys
// must still match at the atomic state/event commit, including PQ-only rotation.
func handshakeIdentityToken(device deviceRecord, state *sessionState) string {
	if handshakeVersion(state) == pqHandshakeVersion {
		return pqIdentityTokenPrefix + device.IdentityKey + ":" + device.PQIdentityAlgorithm + ":" + device.PQIdentityKey
	}
	return device.IdentityKey
}

func matchesHandshakeIdentity(device deviceRecord, expected string) bool {
	if expected == "" {
		return true
	}
	if strings.HasPrefix(expected, pqIdentityTokenPrefix) {
		return expected == pqIdentityTokenPrefix+device.IdentityKey+":"+device.PQIdentityAlgorithm+":"+device.PQIdentityKey
	}
	return device.IdentityKey == expected
}

type handshakeAcknowledgment struct {
	version       int
	suite         string
	ephemeral     string
	kemCiphertext string
	pqSignature   string
	signature     string
	transcript    string
}

func parseHandshakeAcknowledgment(body map[string]any) (handshakeAcknowledgment, error) {
	version, suite, err := parseHandshakeProtocol(body)
	if err != nil {
		return handshakeAcknowledgment{}, err
	}
	result := handshakeAcknowledgment{version: version, suite: suite,
		ephemeral:  strings.TrimSpace(firstStringMap(body, "agent_ephemeral_public_key", "agentEphemeralPublicKey")),
		signature:  strings.TrimSpace(firstStringMap(body, "agent_identity_signature", "agentIdentitySignature")),
		transcript: strings.TrimSpace(firstStringMap(body, "transcript_hash", "transcriptHash")),
	}
	hashBytes := handshakeHashBytes
	if version == pqHandshakeVersion {
		hashBytes = pqHandshakeHashBytes
		result.signature, _ = body["agent_identity_signature"].(string)
		result.transcript, _ = body["transcript_hash"].(string)
	}
	if validateCanonicalBase64Size(result.signature, handshakeSignatureBytes) != nil {
		return result, errors.New("invalid agent identity signature")
	}
	if validateCanonicalBase64Size(result.transcript, hashBytes) != nil {
		return result, errors.New("invalid transcript hash")
	}
	if version == pqHandshakeVersion {
		for _, name := range []string{"agent_ephemeral_public_key", "agentEphemeralPublicKey"} {
			if _, exists := body[name]; exists {
				return result, errors.New("v2 handshake must not contain agent_ephemeral_public_key")
			}
		}
		result.kemCiphertext, _ = body["agent_kem_ciphertext"].(string)
		result.pqSignature, _ = body["agent_pq_identity_signature"].(string)
		if validateCanonicalBase64Size(result.kemCiphertext, mlkem768CiphertextBytes) != nil {
			return result, errors.New("invalid agent_kem_ciphertext")
		}
		if validateCanonicalBase64Size(result.pqSignature, mldsa65SignatureBytes) != nil {
			return result, errors.New("invalid agent_pq_identity_signature")
		}
	} else if validateCanonicalBase64Size(result.ephemeral, handshakePublicKeyBytes) != nil ||
		gatewaycrypto.ValidateX25519PublicKey(result.ephemeral) != nil {
		return result, errors.New("invalid ephemeral public key")
	}
	return result, nil
}

func (ack handshakeAcknowledgment) verify(state *sessionState, device deviceRecord) error {
	if ack.version != handshakeVersion(state) || ack.suite != state.CryptoSuite {
		return errors.New("handshake protocol mismatch")
	}
	var expected string
	if ack.version == pqHandshakeVersion {
		if !validPQIdentity(device) {
			return errors.New("post-quantum device identity not registered")
		}
		conversationID := state.ConversationID
		if conversationID == "" {
			conversationID = defaultConversationIDForSession(state.SessionID)
		}
		expected = gatewaycrypto.BuildTranscriptHashV2(ack.suite, state.SessionID, state.HandshakeID,
			state.DeviceID, conversationID, state.ClientEphemeralPublicKey, state.ClientSessionNonce,
			ack.kemCiphertext, device.IdentityKey, device.PQIdentityKey)
	} else {
		expected = gatewaycrypto.BuildTranscriptHash(state.SessionID, state.HandshakeID,
			state.ClientEphemeralPublicKey, state.ClientSessionNonce, ack.ephemeral)
	}
	if !gatewaycrypto.ConstantTimeEqualBase64(expected, ack.transcript) {
		return errors.New("transcript hash mismatch")
	}
	verify := gatewaycrypto.VerifyAgentSignature
	if ack.version == pqHandshakeVersion {
		verify = gatewaycrypto.VerifyAgentSignatureV2
	}
	if err := verify(device.IdentityKey, ack.transcript, ack.signature); err != nil {
		return fmt.Errorf("%w: %v", errHandshakeSignature, err)
	}
	// The gateway checks the ML-DSA signature's encoding/size only. The native
	// client must verify BOTH signatures before deriving or using session keys.
	return nil
}

func (ack handshakeAcknowledgment) apply(state *sessionState) {
	state.AgentEphemeralPublicKey = ack.ephemeral
	state.AgentKEMCiphertext = ack.kemCiphertext
	state.AgentPQIdentitySignature = ack.pqSignature
	state.AgentIdentitySignature = ack.signature
	state.TranscriptHash = ack.transcript
}

func (ack handshakeAcknowledgment) appendTo(frame map[string]any) {
	frame["agent_identity_signature"] = ack.signature
	frame["transcript_hash"] = ack.transcript
	if ack.version == pqHandshakeVersion {
		frame["protocol_version"] = ack.version
		frame["crypto_suite"] = ack.suite
		frame["agent_kem_ciphertext"] = ack.kemCiphertext
		frame["agent_pq_identity_signature"] = ack.pqSignature
		delete(frame, "agent_ephemeral_public_key")
		delete(frame, "agentEphemeralPublicKey")
	} else {
		frame["agent_ephemeral_public_key"] = ack.ephemeral
	}
}
