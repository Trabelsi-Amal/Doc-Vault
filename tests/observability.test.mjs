// 4.7 : vérifie que les journaux ne contiennent aucune valeur sensible, que les métriques sont
// exposées au format Prometheus, et que le garde-fou des liens publics bloque une énumération.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Base de test jetable (shareLinkGuard.ts ouvre la base pour la rotation des liens).
process.env.DOCVAULT_DB_PATH = join(mkdtempSync(join(tmpdir(), 'docvault-obs-test-')), 'test.db');
const { accountRef, log, metrics, renderMetrics } = await import('../backend/observability.ts');
const { isShareLookupBlocked, recordShareLookupFailure, rotatePredictableShareLinks, SHARE_GUARD } = await import('../backend/shareLinkGuard.ts');
const { db } = await import('../database/db.ts');

function captureLog(fn) {
  const lines = [];
  const out = process.stdout.write.bind(process.stdout);
  const err = process.stderr.write.bind(process.stderr);
  process.stdout.write = chunk => { lines.push(String(chunk)); return true; };
  process.stderr.write = chunk => { lines.push(String(chunk)); return true; };
  try { fn(); } finally { process.stdout.write = out; process.stderr.write = err; }
  return lines.map(l => JSON.parse(l));
}

test('une ligne de journal est du JSON et caviarde les clés sensibles', () => {
  const [entry] = captureLog(() => log('warn', 'test.event', {
    request_id: 'abc12345', password: 'hunter2', token: 't0k3n', email: 'a@b.test', fileContentBase64: 'AAAA', route: '/x',
  }));
  assert.equal(entry.event, 'test.event');
  assert.equal(entry.level, 'warn');
  assert.equal(entry.request_id, 'abc12345');
  for (const key of ['password', 'token', 'email', 'fileContentBase64']) assert.equal(entry[key], '[REDACTED]');
  assert.equal(entry.route, '/x');
});

test('un compte est pseudonymisé, pas écrit en clair', () => {
  const ref = accountRef('Victime@Example.test ');
  assert.match(ref, /^acct-[0-9a-f]{16}$/);
  assert.equal(ref, accountRef('victime@example.test'));
  assert.ok(!ref.includes('victime'));
});

test('les métriques sont rendues au format Prometheus', () => {
  metrics.logins.inc({ result: 'failure' });
  metrics.shareLinkAccess.inc({ result: 'not_found' });
  const text = renderMetrics();
  assert.match(text, /# TYPE docvault_auth_login_total counter/);
  assert.match(text, /docvault_auth_login_total\{result="failure"\} \d+/);
  assert.match(text, /docvault_share_link_access_total\{result="not_found"\} \d+/);
});

test('le garde-fou bloque une adresse après trop d\'échecs, puis la libère après la fenêtre', () => {
  const ip = '198.51.100.7';
  const t0 = 1_000_000;
  for (let i = 0; i < SHARE_GUARD.MAX_FAILURES - 1; i++) recordShareLookupFailure(ip, t0);
  assert.equal(isShareLookupBlocked(ip, t0), false);
  recordShareLookupFailure(ip, t0);
  assert.equal(isShareLookupBlocked(ip, t0), true);
  assert.equal(isShareLookupBlocked('198.51.100.8', t0), false);
  assert.equal(isShareLookupBlocked(ip, t0 + SHARE_GUARD.WINDOW_MS + 1), false);
});

test('faille 6 : le lien prévisible lnk-01 du jeu de données est renommé', () => {
  assert.ok(db.prepare("SELECT 1 FROM share_links WHERE id='lnk-01'").get(), 'lnk-01 existe avant la rotation');
  captureLog(() => rotatePredictableShareLinks());
  assert.equal(db.prepare("SELECT 1 FROM share_links WHERE id='lnk-01'").get(), undefined);
  for (const { id } of db.prepare('SELECT id FROM share_links').all()) assert.match(id, /^lnk-[0-9a-f]{48}$/);
});
