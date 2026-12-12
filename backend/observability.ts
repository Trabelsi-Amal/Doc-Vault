// 4.7 Observabilité : journaux JSON structurés, identifiant de corrélation et métriques de sécurité.
// Conçu pour ne modifier aucune route existante : les événements de sécurité sont déduits de la
// route appelée et du code de réponse, une fois la réponse envoyée.
// Règle : aucune valeur sensible n'est journalisée (mot de passe, jeton, contenu de document,
// identifiant de lien de partage, adresse e-mail en clair). Les routes sont journalisées sous
// leur forme générique (/api/v1/documents/public/:linkId), jamais avec les valeurs réelles.
import { createHash, randomUUID } from 'crypto';
import type { Express, NextFunction, Request, Response } from 'express';

type Level = 'info' | 'warn' | 'error';
type Fields = Record<string, unknown>;

const SERVICE = 'docvault-backend';
// Garde-fou : toute clé dont le nom évoque un secret est caviardée, même si un appelant l'oublie.
const SENSITIVE_KEY = /pass|token|secret|authorization|cookie|api[-_]?key|master[-_]?key|content|base64|email/i;

function redact(fields: Fields): Fields {
  const out: Fields = {};
  for (const [key, value] of Object.entries(fields)) {
    if (value === undefined) continue;
    out[key] = SENSITIVE_KEY.test(key) ? '[REDACTED]' : value;
  }
  return out;
}

export function log(level: Level, event: string, fields: Fields = {}) {
  const entry = { ts: new Date().toISOString(), level, service: SERVICE, event, ...redact(fields) };
  const line = JSON.stringify(entry) + '\n';
  if (level === 'info') process.stdout.write(line);
  else process.stderr.write(line);
}

// Pseudonymise un compte : permet de corréler les tentatives sur un même compte sans écrire l'adresse.
// Limite : un hachage sans sel se retrouve par dictionnaire si l'on connaît déjà l'adresse ciblée.
export function accountRef(email: string) {
  return 'acct-' + createHash('sha256').update(String(email).trim().toLowerCase()).digest('hex').slice(0, 16);
}

export function clientIp(req: Request) {
  return req.ip || req.socket.remoteAddress || 'unknown';
}

// Événement de sécurité rattaché à la requête en cours (identifiant de corrélation + IP).
export function securityEvent(req: Request, res: Response, level: Level, event: string, fields: Fields = {}) {
  log(level, event, { request_id: res.locals.requestId, ip: clientIp(req), ...fields });
}

// ---------------------------------------------------------------------------------------------
// Métriques au format texte Prometheus (sans dépendance supplémentaire dans l'image).
// ---------------------------------------------------------------------------------------------
const escapeLabel = (value: string) => value.replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/"/g, '\\"');

class Counter {
  private values = new Map<string, number>();
  constructor(readonly name: string, readonly help: string, readonly labelNames: string[] = []) {}

  // Publie la série à 0 dès le démarrage : sans cela, une rafale qui crée la série entre deux
  // collectes donne increase() = 0 côté Prometheus et l'alerte ne se déclenche pas.
  init(labels: Record<string, string>) {
    const key = JSON.stringify(this.labelNames.map(n => labels[n] ?? ''));
    if (!this.values.has(key)) this.values.set(key, 0);
    return this;
  }

  inc(labels: Record<string, string> = {}, value = 1) {
    const key = JSON.stringify(this.labelNames.map(n => labels[n] ?? ''));
    this.values.set(key, (this.values.get(key) ?? 0) + value);
  }

  render() {
    const lines = [`# HELP ${this.name} ${this.help}`, `# TYPE ${this.name} counter`];
    for (const [key, value] of this.values) {
      const labelValues = JSON.parse(key) as string[];
      const labelText = this.labelNames.map((n, i) => `${n}="${escapeLabel(labelValues[i])}"`).join(',');
      lines.push(`${this.name}${labelText ? `{${labelText}}` : ''} ${value}`);
    }
    return lines.join('\n');
  }
}

export const metrics = {
  httpRequests: new Counter('docvault_http_requests_total', 'Requêtes HTTP traitées, par route générique et code de statut.', ['method', 'route', 'status']),
  logins: new Counter('docvault_auth_login_total', 'Tentatives de connexion par résultat (success, failure, blocked).', ['result']),
  accessDenied: new Counter('docvault_access_denied_total', 'Réponses 401/403 hors connexion (accès refusé ou jeton invalide).', ['status']),
  shareLinkAccess: new Counter('docvault_share_link_access_total', 'Accès aux liens publics par résultat (ok, not_found, bad_passphrase, throttled).', ['result']),
};
for (const result of ['success', 'failure', 'blocked']) metrics.logins.init({ result });
for (const status of ['401', '403']) metrics.accessDenied.init({ status });
for (const result of ['ok', 'not_found', 'bad_passphrase', 'throttled']) metrics.shareLinkAccess.init({ result });
const startedAt = Date.now() / 1000;

export function renderMetrics() {
  const parts = Object.values(metrics).map(c => c.render());
  parts.push('# HELP docvault_process_start_time_seconds Heure de démarrage du processus (epoch).',
    '# TYPE docvault_process_start_time_seconds gauge', `docvault_process_start_time_seconds ${startedAt}`);
  return parts.join('\n') + '\n';
}

export function metricsHandler(_req: Request, res: Response) {
  res.type('text/plain; version=0.0.4; charset=utf-8').send(renderMetrics());
}

// ---------------------------------------------------------------------------------------------
// Identifiant de corrélation + journal d'accès JSON + compteur HTTP.
// ---------------------------------------------------------------------------------------------
const REQUEST_ID = /^[A-Za-z0-9._-]{8,128}$/;
const QUIET_PATHS = new Set(['/api/health', '/metrics']);

function routeLabel(req: Request) {
  // Route générique uniquement : les valeurs (identifiants, liens) ne sortent jamais dans les journaux.
  return req.route?.path ? `${req.baseUrl}${req.route.path}` : 'unmatched';
}

const LOGIN_ROUTE = '/api/v1/auth/login';
const SHARE_ROUTES = new Set(['/api/v1/documents/public/:linkId', '/api/v1/documents/public/:linkId/download']);

// Déduit l'événement de sécurité de la route et du statut, sans toucher au code des routes.
function securityEventFor(req: Request, res: Response, route: string, status: number) {
  if (route === LOGIN_ROUTE && req.method === 'POST') {
    const account = accountRef(String(req.body?.email || ''));
    if (status === 200) { metrics.logins.inc({ result: 'success' }); securityEvent(req, res, 'info', 'auth.login_success', { account }); }
    else if (status === 401) { metrics.logins.inc({ result: 'failure' }); securityEvent(req, res, 'warn', 'auth.login_failed', { account }); }
    else if (status === 429) { metrics.logins.inc({ result: 'blocked' }); securityEvent(req, res, 'warn', 'auth.login_rate_limited', { account }); }
    return;
  }
  if (SHARE_ROUTES.has(route) || (route === 'unmatched' && req.originalUrl.startsWith('/api/v1/documents/public/'))) {
    const result = status === 200 ? 'ok' : status === 404 ? 'not_found' : status === 401 ? 'bad_passphrase' : status === 429 ? 'throttled' : null;
    if (!result) return;
    metrics.shareLinkAccess.inc({ result });
    const event = { ok: 'share.link_opened', not_found: 'share.link_not_found', bad_passphrase: 'share.bad_passphrase', throttled: 'share.lookup_throttled' }[result];
    securityEvent(req, res, result === 'ok' ? 'info' : 'warn', event);
    return;
  }
  if (status === 401 || status === 403) metrics.accessDenied.inc({ status: String(status) });
}

export function requestContext(req: Request, res: Response, next: NextFunction) {
  const incoming = req.get('x-request-id');
  const requestId = incoming && REQUEST_ID.test(incoming) ? incoming : randomUUID();
  res.locals.requestId = requestId;
  res.setHeader('X-Request-Id', requestId);
  const start = process.hrtime.bigint();

  res.on('finish', () => {
    if (QUIET_PATHS.has(req.path)) return;
    const route = routeLabel(req);
    const status = res.statusCode;
    metrics.httpRequests.inc({ method: req.method, route, status: String(status) });
    securityEventFor(req, res, route, status);
    const level: Level = status >= 500 ? 'error' : status === 401 || status === 403 || status === 429 ? 'warn' : 'info';
    log(level, 'http.request', {
      request_id: requestId,
      method: req.method,
      route,
      status,
      duration_ms: Math.round(Number(process.hrtime.bigint() - start) / 1e5) / 10,
      ip: clientIp(req),
      user_agent: (req.get('user-agent') || '').slice(0, 200),
    });
  });
  next();
}

// Point d'entrée unique, appelé une fois dans backend/index.ts avant les routes.
export function installObservability(app: Express, extra: Array<(app: Express) => void> = []) {
  app.use(requestContext);
  for (const install of extra) install(app);
  app.get('/metrics', metricsHandler);
  log('info', 'observability.installed', { metrics_path: '/metrics' });
}
