import test from 'node:test';
import assert from 'node:assert/strict';
import { createAuth, describeFailure } from '../src/auth.js';

function memoryStorage() {
  const map = new Map();
  return {
    getItem: (key) => map.get(key) ?? null,
    setItem: (key, value) => map.set(key, value),
    removeItem: (key) => map.delete(key)
  };
}

test('req_auth_ui_001_token_is_stored_and_sent_as_bearer', () => {
  const auth = createAuth(memoryStorage());
  assert.equal(auth.get(), '');
  assert.deepEqual(auth.headers({ a: 'b' }), { a: 'b' });
  assert.equal(auth.save('dummy-ui-secret'), true);
  assert.equal(auth.get(), 'dummy-ui-secret');
  assert.deepEqual(auth.headers({ a: 'b' }), { a: 'b', authorization: 'Bearer dummy-ui-secret' });
});

test('req_auth_ui_001_forget_clears_the_token', () => {
  const auth = createAuth(memoryStorage());
  auth.save('dummy-ui-secret');
  auth.forget();
  assert.equal(auth.get(), '');
  assert.equal('authorization' in auth.headers(), false);
});

test('req_auth_ui_001_broken_storage_never_throws', () => {
  const broken = {
    getItem() { throw new Error('denied'); },
    setItem() { throw new Error('denied'); },
    removeItem() { throw new Error('denied'); }
  };
  const auth = createAuth(broken);
  assert.equal(auth.get(), '');
  assert.equal(auth.save('x'), false);
  assert.doesNotThrow(() => auth.forget());
  assert.deepEqual(auth.headers(), {});
  assert.equal(createAuth(null).get(), '');
});

test('req_auth_ui_001_failures_have_russian_messages', () => {
  assert.match(describeFailure(401, 'x'), /Неверный пароль/);
  assert.match(describeFailure(429, 'x'), /подождите 30 секунд/);
  assert.match(describeFailure(503, 'x'), /api_token/);
  assert.equal(describeFailure(500, 'boom'), 'boom');
});
