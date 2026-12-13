(function (root) {
  'use strict';

  const protocolVersion = 2;
  const suite = 'mlkem768-mldsa65-ed25519-aes256gcm-v2';
  const textEncoder = new TextEncoder();
  let capabilityCheck;

  function failure(code, message) {
    const error = new Error(message);
    error.code = code;
    return error;
  }

  function unsupported() {
    return failure('post_quantum_browser_unsupported',
      'This browser cannot open a post-quantum encrypted connection. Update to the latest Chrome or use the native macOS app.');
  }

  function decode(value, size, label) {
    if (typeof value !== 'string' || value.length !== Math.ceil(size / 3) * 4) {
      throw failure('invalid_handshake', `Invalid ${label}.`);
    }
    let binary;
    try { binary = atob(value); } catch { throw failure('invalid_handshake', `Invalid ${label}.`); }
    if (binary.length !== size || btoa(binary) !== value) {
      throw failure('invalid_handshake', `Invalid ${label}.`);
    }
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  }

  function encode(bytes) {
    return btoa(String.fromCharCode(...bytes));
  }

  function record(value, label) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      throw failure('invalid_handshake', `Invalid ${label}.`);
    }
    return value;
  }

  function validateIdentity(raw) {
    record(raw, 'agent identity');
    if (raw.algorithm !== 'ed25519' || raw.pq_algorithm !== 'ml-dsa-65') {
      throw failure('post_quantum_identity_required',
        'This agent has no supported post-quantum identity. Update and restart the agent.');
    }
    decode(raw.public_key, 32, 'Ed25519 identity key');
    decode(raw.pq_public_key, 1952, 'ML-DSA-65 identity key');
    return Object.freeze({
      algorithm: 'ed25519', public_key: raw.public_key,
      pq_algorithm: 'ml-dsa-65', pq_public_key: raw.pq_public_key,
    });
  }

  async function requireCapabilities() {
    if (!capabilityCheck) {
      capabilityCheck = (async () => {
        const subtle = root.crypto?.subtle;
        if (!subtle || typeof subtle.decapsulateBits !== 'function') throw unsupported();
        // Probe the actual algorithm and raw public-key format, not only the
        // presence of newly added methods. Older engines expose partial APIs.
        const probe = await subtle.generateKey('ML-DSA-65', false, ['sign', 'verify']);
        const publicBytes = await subtle.exportKey('raw-public', probe.publicKey);
        if (publicBytes.byteLength !== 1952) throw unsupported();
        const verifyKey = await subtle.importKey('raw-public', publicBytes, 'ML-DSA-65', false, ['verify']);
        await subtle.verify('ML-DSA-65', verifyKey, new Uint8Array(3309), new Uint8Array(64));
      })().catch(() => { throw unsupported(); });
    }
    return capabilityCheck;
  }

  async function generateClientEphemeral() {
    await requireCapabilities();
    let pair;
    let privateKey;
    let publicBytes;
    try {
      pair = await root.crypto.subtle.generateKey('ML-KEM-768', false, ['encapsulateBits', 'decapsulateBits']);
      privateKey = pair.privateKey;
      publicBytes = new Uint8Array(await root.crypto.subtle.exportKey('raw-public', pair.publicKey));
      if (privateKey.extractable || publicBytes.length !== 1184) throw unsupported();
    } catch {
      privateKey = null;
      throw unsupported();
    } finally {
      pair = null;
    }
    const publicKeyRawBase64 = encode(publicBytes);
    return Object.freeze({
      get privateKey() { return privateKey; },
      publicKeyRawBase64,
      // CryptoKey storage belongs to the browser; release references early.
      dispose() { privateKey = null; },
    });
  }

  function identifier(value, label) {
    if (typeof value !== 'string' || !value || value !== value.trim() || textEncoder.encode(value).length > 4096) {
      throw failure('invalid_handshake', `Invalid ${label}.`);
    }
    return value;
  }

  function bindReturnedIdentifiers(ack, context) {
    for (const [snake, camel] of [
      ['session_id', 'sessionId'], ['handshake_id', 'handshakeId'],
      ['device_id', 'deviceId'], ['conversation_id', 'conversationId'],
    ]) {
      for (const name of [snake, camel]) {
        if (Object.prototype.hasOwnProperty.call(ack, name) && ack[name] !== context[camel]) {
          throw failure('handshake_context_mismatch', `The agent returned a different ${snake}.`);
        }
      }
    }
  }

  function transcriptBytes(fields) {
    const encoded = fields.map((field) => textEncoder.encode(field));
    const bytes = new Uint8Array(encoded.reduce((size, field) => size + 4 + field.length, 0));
    const view = new DataView(bytes.buffer);
    let offset = 0;
    for (const field of encoded) {
      view.setUint32(offset, field.length, false);
      bytes.set(field, offset + 4);
      offset += 4 + field.length;
    }
    return bytes;
  }

  function equalBytes(left, right) {
    if (left.length !== right.length) return false;
    let mismatch = 0;
    for (let index = 0; index < left.length; index++) mismatch |= left[index] ^ right[index];
    return mismatch === 0;
  }

  async function finishHandshake({ ephemeral, context: suppliedContext, identity: rawIdentity, ack } = {}) {
    let sharedSecret;
    let material;
    try {
      record(ephemeral, 'ephemeral key');
      record(suppliedContext, 'handshake context');
      record(ack, 'agent acknowledgment');
      const privateKey = ephemeral.privateKey;
      if (!privateKey || privateKey.type !== 'private' || privateKey.algorithm?.name !== 'ML-KEM-768'
        || privateKey.extractable || typeof ephemeral.dispose !== 'function') {
        throw failure('handshake_disposed', 'This encrypted connection attempt has ended. Reconnect to try again.');
      }
      const assertLive = () => {
        if (ephemeral.privateKey !== privateKey) {
          throw failure('handshake_disposed', 'This encrypted connection attempt has ended. Reconnect to try again.');
        }
      };
      if (ack.protocol_version !== protocolVersion || ack.crypto_suite !== suite
        || ('protocolVersion' in ack && ack.protocolVersion !== protocolVersion)
        || ('cryptoSuite' in ack && ack.cryptoSuite !== suite)
        || ('agent_ephemeral_public_key' in ack) || ('agentEphemeralPublicKey' in ack)) {
        throw failure('handshake_protocol_mismatch', 'The agent did not return the required post-quantum handshake.');
      }
      if ('status' in ack && ack.status !== 'agent_acknowledged' && ack.status !== 'ok') {
        throw failure('invalid_handshake', 'The agent has not acknowledged this encrypted connection.');
      }
      const context = {};
      for (const name of ['sessionId', 'handshakeId', 'deviceId', 'conversationId']) {
        context[name] = identifier(suppliedContext[name], name);
      }
      context.clientSessionNonce = suppliedContext.clientSessionNonce;
      const publicKeyRawBase64 = ephemeral.publicKeyRawBase64;
      decode(publicKeyRawBase64, 1184, 'ML-KEM-768 public key');
      decode(context.clientSessionNonce, 16, 'client nonce');
      bindReturnedIdentifiers(ack, context);
      const identity = validateIdentity(rawIdentity);
      const ciphertextBase64 = ack.agent_kem_ciphertext;
      const ciphertext = decode(ciphertextBase64, 1088, 'ML-KEM-768 ciphertext');
      const edSignature = decode(ack.agent_identity_signature, 64, 'Ed25519 signature');
      const pqSignature = decode(ack.agent_pq_identity_signature, 3309, 'ML-DSA-65 signature');
      const claimedHash = decode(ack.transcript_hash, 64, 'transcript hash');
      const subtle = root.crypto?.subtle;
      if (!subtle || typeof subtle.decapsulateBits !== 'function') throw unsupported();
      const transcript = transcriptBytes([
        'commands.com/gateway/handshake/v2', suite,
        context.sessionId, context.handshakeId, context.deviceId, context.conversationId,
        publicKeyRawBase64, context.clientSessionNonce, ciphertextBase64,
        identity.public_key, identity.pq_public_key,
      ]);
      const digest = new Uint8Array(await subtle.digest('SHA-512', transcript));
      if (!equalBytes(digest, claimedHash)) throw failure('handshake_transcript_mismatch', 'The encrypted connection transcript did not match.');
      const edPublic = await subtle.importKey('raw', decode(identity.public_key, 32, 'Ed25519 identity key'), 'Ed25519', false, ['verify']);
      const pqPublic = await subtle.importKey('raw-public', decode(identity.pq_public_key, 1952, 'ML-DSA-65 identity key'), 'ML-DSA-65', false, ['verify']);
      const signatures = await Promise.all([
        subtle.verify('Ed25519', edPublic, edSignature, digest),
        subtle.verify('ML-DSA-65', pqPublic, pqSignature, digest),
      ]);
      if (!signatures.every(Boolean)) throw failure('handshake_identity_verification_failed', 'The agent identity signatures could not be verified.');
      // Both identities must authenticate the complete transcript before any
      // ciphertext decapsulation or key derivation occurs.
      assertLive();
      sharedSecret = new Uint8Array(await subtle.decapsulateBits('ML-KEM-768', privateKey, ciphertext));
      if (sharedSecret.length !== 32) throw failure('invalid_handshake', 'Invalid ML-KEM shared secret.');
      assertLive();
      const hkdfKey = await subtle.importKey('raw', sharedSecret, 'HKDF', false, ['deriveBits']);
      material = new Uint8Array(await subtle.deriveBits({
        name: 'HKDF', hash: 'SHA-256', salt: digest,
        info: textEncoder.encode(`commands.com/gateway/v2/e2ee/${suite}`),
      }, hkdfKey, 96 * 8));
      assertLive();
      return {
        clientToAgent: material.slice(0, 32),
        agentToClient: material.slice(32, 64),
        control: material.slice(64, 96),
      };
    } finally {
      sharedSecret?.fill(0);
      material?.fill(0);
      if (typeof ephemeral?.dispose === 'function') ephemeral.dispose();
    }
  }

  root.CommandsRelayV2 = Object.freeze({ protocolVersion, suite, generateClientEphemeral, validateIdentity, finishHandshake });
})(globalThis);
