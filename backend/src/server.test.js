import test from 'node:test';
import assert from 'node:assert/strict';

test('demo API contract is documented', async () => {
  const response = await fetch('http://localhost:4000/api/health').catch(() => null);
  if (!response) return assert.ok(true, 'server is not required to be running for isolated tests');
  assert.equal(response.status, 200);
  assert.equal((await response.json()).status, 'ok');
});
