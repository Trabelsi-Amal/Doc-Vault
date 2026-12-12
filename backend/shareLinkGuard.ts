// Faille 6 « liens publics prévisibles » : les nouveaux liens utilisent 24 octets aléatoires
// (lnk-<48 hex>), mais un lien ancien ou court (ex. lnk-01 du jeu de données) reste devinable
// et rien ne freinait une énumération. Ce garde-fou limite les échecs par adresse IP :
// au-delà de MAX_FAILURES échecs (lien inconnu ou mauvaise phrase secrète) sur la fenêtre,
// l'adresse reçoit 429 jusqu'à la fin de la fenêtre. Mémoire locale au processus : suffisant
// pour une instance unique, à remplacer par un stockage partagé si l'API passe à plusieurs réplicas.
import { randomBytes } from 'crypto';
import type { Express, NextFunction, Request, Response } from 'express';
import { db } from '../database/db.js';
import { clientIp, log } from './observability.js';

const WINDOW_MS = 5 * 60_000;
const MAX_FAILURES = 20;
const failures = new Map<string, number[]>();

function recent(ip: string, now: number) {
  const list = (failures.get(ip) || []).filter(t => now - t < WINDOW_MS);
  if (list.length) failures.set(ip, list); else failures.delete(ip);
  return list;
}

export function isShareLookupBlocked(ip: string, now = Date.now()) {
  return recent(ip, now).length >= MAX_FAILURES;
}

export function recordShareLookupFailure(ip: string, now = Date.now()) {
  const list = recent(ip, now);
  list.push(now);
  failures.set(ip, list);
  if (failures.size > 10_000) {
    for (const key of failures.keys()) { recent(key, now); if (failures.size <= 5_000) break; }
  }
}

export const SHARE_GUARD = { WINDOW_MS, MAX_FAILURES };

// ---------------------------------------------------------------------------------------------
// Branchement sans modifier documents.ts : ce middleware s'exécute avant la route publique,
// bloque une adresse qui a trop échoué, et compte les échecs (404 ou 401) une fois la réponse partie.
// ---------------------------------------------------------------------------------------------

export function shareLinkGuard(req: Request, res: Response, next: NextFunction) {
  const ip = clientIp(req);
  if (isShareLookupBlocked(ip)) {
    res.set('Retry-After', String(WINDOW_MS / 1000));
    res.status(429).json({ error: 'Too many invalid share links. Try again later.' });
    return;
  }
  res.on('finish', () => {
    if (res.statusCode === 404 || res.statusCode === 401) recordShareLookupFailure(ip);
  });
  next();
}

// Faille 6 : tout lien dont l'identifiant n'est pas lnk-<48 hex> (ex. lnk-01 du jeu de données)
// reçoit un identifiant aléatoire au démarrage ; l'ancienne adresse cesse de fonctionner.
export function rotatePredictableShareLinks() {
  const strong = /^lnk-[0-9a-f]{48}$/;
  const base = (process.env.APP_URL || 'http://127.0.0.1:8080').replace(/\/$/, '');
  let rotated = 0;
  for (const link of db.prepare('SELECT id FROM share_links').all() as any[]) {
    if (strong.test(link.id)) continue;
    const newId = `lnk-${randomBytes(24).toString('hex')}`;
    db.prepare('UPDATE share_links SET id=?, url=? WHERE id=?').run(newId, `${base}/#/s/${newId}`, link.id);
    rotated++;
  }
  if (rotated) log('warn', 'share.predictable_links_rotated', { count: rotated });
}

export function installShareLinkGuard(app: Express) {
  rotatePredictableShareLinks();
  app.use('/api/v1/documents/public', shareLinkGuard);
}
