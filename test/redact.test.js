import assert from 'node:assert/strict';
import { test } from 'node:test';
import { MAX_INPUT, redact } from '../site/redact.js';

test('redacts common credential fields in JSON, query strings and key-value logs', () => {
  assert.deepEqual(redact(String.raw`{"clientSecret":"fake \"quoted\" secret","ok":true} password='synthetic phrase' /?api_key=sample%3D&ok=1 DB_PASSWORD=another`), {
    text: '{"clientSecret":"[REDACTED_CREDENTIAL]","ok":true} password=\'[REDACTED_CREDENTIAL]\' /?api_key=[REDACTED_CREDENTIAL]&ok=1 DB_PASSWORD=[REDACTED_CREDENTIAL]',
    count: 4,
  });
});

test('redacts cookies and authorization header contents without leaking secondary values', () => {
  assert.equal(redact('Cookie: first=fake; second=sample\r\nAuthorization: Digest username="fake", response="example"\r\nstatus=ok').text,
    'Cookie: [REDACTED_COOKIE]\r\nAuthorization: [REDACTED_CREDENTIAL]\r\nstatus=ok');
});

test('redacts URL userinfo and synthetic token formats', () => {
  assert.equal(redact('postgresql://fake:p%40ss@database/path ghp_abcdefghijklmnopqrstuvwxyz0123456789 eyJfake.payload.signature Bearer fake.token').text,
    'postgresql://[REDACTED_CREDENTIAL]@database/path [REDACTED_TOKEN] [REDACTED_TOKEN] Bearer [REDACTED_CREDENTIAL]');
});

test('redacts contact details, card numbers and IP addresses', () => {
  assert.equal(redact('café+tag@example.test 192.0.2.1:443 [2001:db8::2]:443 ::ffff:192.0.2.1 123-45-6789 (202) 555-0123 4111 1111 1111 1111').text,
    '[REDACTED_EMAIL] [REDACTED_IP]:443 [REDACTED_IP]:443 [REDACTED_IP] [REDACTED_SSN] [REDACTED_PHONE] [REDACTED_CARD]');
});

test('redacts unlabeled valid card numbers in common grouped and compact formats', () => {
  assert.deepEqual(redact('card 4111111111111111 / 5555-5555-5555-4444 / 4111\u00a01111\u202f1111 1111 / 4111111111111112'), {
    text: 'card [REDACTED_CARD] / [REDACTED_CARD] / [REDACTED_CARD] / 4111111111111112', count: 3,
  });
});

test('redacts labeled payment fields even when numbers are masked or fail a checksum', () => {
  assert.equal(redact('cardNumber=4111 1111 1111 1112 card_last4=1112 card_number=**** **** **** 1112 cvv=123 cardPIN=0000 cardExpiry=12/30 status=ok').text,
    'cardNumber=[REDACTED_CARD] card_last4=[REDACTED_CARD] card_number=[REDACTED_CARD] cvv=[REDACTED_CARD_SECURITY] cardPIN=[REDACTED_CARD_SECURITY] cardExpiry=[REDACTED_CARD_SECURITY] status=ok');
  assert.deepEqual(JSON.parse(redact('{"creditCardNumber":"4111111111111112","cardExpirationDate":"12/30"}').text), {
    creditCardNumber: '[REDACTED_CARD]', cardExpirationDate: '[REDACTED_CARD_SECURITY]',
  });
});

test('redacts formatted international phones, extensions and labeled compact numbers', () => {
  const text = '+44 (0)20 7946 0958 ext. 123 / +61255500123 / +1 (202) 555-0123 x99 / (202)5550123 / mobile=02079460958 / fax: 020 7946 0958 #14 / order=2025550123';
  assert.equal(redact(text).text,
    '[REDACTED_PHONE] / [REDACTED_PHONE] / [REDACTED_PHONE] / [REDACTED_PHONE] / mobile=[REDACTED_PHONE] / fax: [REDACTED_PHONE] / order=2025550123');
});

test('redacts labeled SSNs, bank identifiers and birth dates', () => {
  assert.equal(redact('ssn=123456789 bankAccountNumber=000123456 routing_number=021000021 iban=GB82 WEST 1234 5698 7654 32 dob=2000-01-01').text,
    'ssn=[REDACTED_SSN] bankAccountNumber=[REDACTED_BANK] routing_number=[REDACTED_BANK] iban=[REDACTED_BANK] dob=[REDACTED_DOB]');
});

test('redacts entire private key blocks, including truncated blocks', () => {
  const log = 'before\n-----BEGIN OPENSSH PRIVATE KEY-----\nsample-data\n-----END OPENSSH PRIVATE KEY-----\nafter\n-----BEGIN PRIVATE KEY-----\ntruncated';
  assert.deepEqual(redact(log), { text: 'before\n[REDACTED_PRIVATE_KEY]\nafter\n[REDACTED_PRIVATE_KEY]', count: 2 });
});

test('treats custom values literally and redacts overlapping matches', () => {
  assert.deepEqual(redact('ababa a.*b axxb Example example', 'aba\na.*b\nExample\n'), {
    text: '[REDACTED_CUSTOM] [REDACTED_CUSTOM] axxb [REDACTED_CUSTOM] example', count: 3,
  });
  assert.equal(redact('abc@example.test-suffix', 'test-suffix').text, '[REDACTED_EMAIL]');
});

test('preserves unmatched log text and rejects oversized input', () => {
  const text = '2026-12-07T12:30:15Z status=200 build=ok host=999.4.3.2';
  assert.deepEqual(redact(text), { text, count: 0 });
  assert.throws(() => redact('a'.repeat(MAX_INPUT + 1)), /too large/i);
  assert.throws(() => redact('log', 'a'.repeat(513)), /custom entries/i);
});