import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readConfig } from './config.ts';

const base = {
  OIDC_ISSUER: 'https://id.example.com/',
  OIDC_CLIENT_ID: 'notes',
  OIDC_CLIENT_SECRET: 'a-long-client-secret',
  APP_URL: 'https://notes.example.com/',
};

test('reads the contract and fills the defaults', () => {
  assert.deepEqual(readConfig(base), {
    issuer: 'https://id.example.com',
    clientId: 'notes',
    clientSecret: 'a-long-client-secret',
    appUrl: 'https://notes.example.com',
    redirectUri: 'https://notes.example.com/auth/callback',
    postLogoutRedirectUri: 'https://notes.example.com/',
    scopes: 'openid profile email',
    groupsClaim: 'groups',
    adminGroup: 'admin',
    allowedGroups: null,
  });
});

test('reads the optional variables', () => {
  const config = readConfig({
    ...base,
    OIDC_SCOPES: 'openid profile groups',
    OIDC_GROUPS_CLAIM: 'roles',
    OIDC_ADMIN_GROUP: 'owners',
    OIDC_ALLOWED_GROUPS: 'family, friends ,',
  });
  assert.equal(config.scopes, 'openid profile groups');
  assert.equal(config.groupsClaim, 'roles');
  assert.equal(config.adminGroup, 'owners');
  assert.deepEqual(config.allowedGroups, ['family', 'friends']);
});

test('names every missing variable at once', () => {
  assert.throws(() => readConfig({ OIDC_ISSUER: 'https://id.example.com' }), /OIDC_CLIENT_ID, OIDC_CLIENT_SECRET, APP_URL/);
});

test('refuses addresses that are not origins', () => {
  assert.throws(() => readConfig({ ...base, APP_URL: 'notes.example.com' }), /APP_URL/);
  assert.throws(() => readConfig({ ...base, APP_URL: 'https://notes.example.com/sub' }), /APP_URL/);
  assert.throws(() => readConfig({ ...base, OIDC_ISSUER: 'ftp://id.example.com' }), /OIDC_ISSUER/);
});

test('refuses plain http away from the local machine', () => {
  assert.throws(() => readConfig({ ...base, APP_URL: 'http://notes.example.com' }), /APP_URL/);
  assert.equal(readConfig({ ...base, APP_URL: 'http://localhost:3000' }).appUrl, 'http://localhost:3000');
});

test('requires openid among the scopes', () => {
  assert.throws(() => readConfig({ ...base, OIDC_SCOPES: 'profile email' }), /openid/);
});
