import { test } from 'node:test';
import assert from 'node:assert/strict';
import { accountEndpoint } from './provider.ts';

const ISSUER = 'https://id.example.com';

test('the announced account page is used when it is on the provider’s own origin', () => {
  assert.equal(accountEndpoint({ account_endpoint: 'https://id.example.com/account' }, ISSUER), 'https://id.example.com/account');
  assert.equal(accountEndpoint({ account_endpoint: 'http://localhost:3000/account' }, 'http://localhost:3000'), 'http://localhost:3000/account');
});

test('anything else is ignored: absent, not a string, another origin, not http(s)', () => {
  for (const value of [undefined, null, 12, '', 'not a url', 'https://evil.example/account', 'http://id.example.com/account', 'javascript:alert(1)', 'https://id.example.com.evil.example/account']) {
    assert.equal(accountEndpoint({ account_endpoint: value }, ISSUER), null, String(value));
  }
});

test('an address carrying credentials is ignored', () => {
  assert.equal(accountEndpoint({ account_endpoint: 'https://user:pw@id.example.com/account' }, ISSUER), null);
});
