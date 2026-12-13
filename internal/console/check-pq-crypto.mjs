// Exercise the exact embedded helper with a fresh synthetic agent. No stored keys.
import assert from 'node:assert/strict';
import { createHash, hkdfSync, randomBytes } from 'node:crypto';
import './gateway-pq.js';

const { subtle } = globalThis.crypto;
const relay = globalThis.CommandsRelayV2;
const b64 = value => Buffer.from(value).toString('base64');
const ed = await subtle.generateKey('Ed25519', false, ['sign', 'verify']);
const pq = await subtle.generateKey('ML-DSA-65', false, ['sign', 'verify']);
const identity = {
  algorithm: 'ed25519',
  public_key: b64(await subtle.exportKey('raw', ed.publicKey)),
  pq_algorithm: 'ml-dsa-65',
  pq_public_key: b64(await subtle.exportKey('raw-public', pq.publicKey)),
};
const suite = 'mlkem768-mldsa65-ed25519-aes256gcm-v2';
const context = {
  sessionId: 'session_test', handshakeId: 'handshake_test',
  deviceId: 'dev_test', conversationId: 'conv_test',
  clientSessionNonce: b64(randomBytes(16)),
};

async function exchange(tamper) {
  const ephemeral = await relay.generateClientEphemeral();
  const publicKey = await subtle.importKey('raw-public',
    Buffer.from(ephemeral.publicKeyRawBase64, 'base64'), 'ML-KEM-768', false, ['encapsulateBits']);
  const { sharedKey, ciphertext } = await subtle.encapsulateBits('ML-KEM-768', publicKey);
  const hash = createHash('sha512');
  for (const field of [
    'commands.com/gateway/handshake/v2', suite,
    context.sessionId, context.handshakeId, context.deviceId, context.conversationId,
    ephemeral.publicKeyRawBase64, context.clientSessionNonce, b64(ciphertext),
    identity.public_key, identity.pq_public_key,
  ]) {
    const length = Buffer.alloc(4);
    length.writeUInt32BE(Buffer.byteLength(field));
    hash.update(length).update(field);
  }
  const digest = hash.digest();
  const ack = {
    protocol_version: 2, crypto_suite: suite, transcript_hash: b64(digest),
    agent_kem_ciphertext: b64(ciphertext),
    agent_identity_signature: b64(await subtle.sign('Ed25519', ed.privateKey, digest)),
    agent_pq_identity_signature: b64(await subtle.sign('ML-DSA-65', pq.privateKey, digest)),
  };
  if (tamper) {
    const signature = Buffer.from(ack[tamper], 'base64');
    signature[0] ^= 1;
    ack[tamper] = b64(signature);
    await assert.rejects(relay.finishHandshake({ ephemeral, context, identity, ack }),
      { code: 'handshake_identity_verification_failed' });
  } else {
    const keys = await relay.finishHandshake({ ephemeral, context, identity, ack });
    const expected = hkdfSync('sha256', Buffer.from(sharedKey), digest,
      'commands.com/gateway/v2/e2ee/' + suite, 96);
    assert.deepEqual(Buffer.concat([keys.clientToAgent, keys.agentToClient, keys.control]),
      Buffer.from(expected));
  }
  assert.equal(ephemeral.privateKey, null);
}

await exchange();
await exchange('agent_identity_signature');
await exchange('agent_pq_identity_signature');
console.log('Verified v2 key agreement, both required signatures and ephemeral-key disposal.');
