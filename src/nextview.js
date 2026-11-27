'use strict';
// Offline parser, CSP/security-header scorecard, static findings, audit/diff Markdown builders
// and CSV exporter for vercel.json, next.config.mjs, next.config.js and next.config.ts.
// Zero Vercel/Next CLI execution, zero eval/vm, zero network calls.

const SECRET_KEY_RE = /(SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|AUTH_?TOKEN|CLIENT_?SECRET|DATABASE_URL|STRIPE_SECRET)/i;
const SAFE_REF_RE = /^(@[a-z0-9._-]+|\$\{[^}]+\}|process\.env\.[A-Za-z0-9_]+)$/;

const SECURITY_HEADERS = [
  { key: 'Content-Security-Policy', short: 'CSP', recommended: "default-src 'self'" },
  { key: 'Strict-Transport-Security', short: 'HSTS', recommended: 'max-age=63072000; includeSubDomains; preload' },
  { key: 'X-Frame-Options', short: 'XFO', recommended: 'DENY or SAMEORIGIN' },
  { key: 'X-Content-Type-Options', short: 'XCTO', recommended: 'nosniff' },
  { key: 'Referrer-Policy', short: 'Referrer', recommended: 'strict-origin-when-cross-origin' },
  { key: 'Permissions-Policy', short: 'Permissions', recommended: 'camera=(), microphone=(), geolocation=()' },
];

function stripJsonc(text) {
  let out = '';
  let i = 0;
  let inStr = false;
  let esc = false;
  while (i < text.length) {
    const ch = text[i];
    const next = text[i + 1];
    if (inStr) {
      out += ch;
      if (esc) esc = false;
      else if (ch === '\\') esc = true;
      else if (ch === '"') inStr = false;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inStr = true;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < text.length && text[i] !== '\n') { out += ' '; i += 1; }
      continue;
    }
    if (ch === '/' && next === '*') {
      out += '  ';
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) {
        out += text[i] === '\n' ? '\n' : ' ';
        i += 1;
      }
      if (i < text.length) { out += '  '; i += 2; }
      continue;
    }
    out += ch;
    i += 1;
  }
  let clean = '';
  inStr = false;
  esc = false;
  for (let j = 0; j < out.length; j += 1) {
    const ch = out[j];
    if (inStr) {
      clean += ch;
      if (esc) esc = false;
      else if (ch === '\\') esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') {
      inStr = true;
      clean += ch;
      continue;
    }
    if (ch === ',') {
      let k = j + 1;
      while (k < out.length && /\s/.test(out[k])) k += 1;
      if (out[k] === '}' || out[k] === ']') {
        clean += ' ';
        continue;
      }
    }
    clean += ch;
  }
  return clean;
}

function findLine(text, needle) {
  if (!needle) return 1;
  const idx = text.indexOf(needle);
  if (idx < 0) return 1;
  let line = 1;
  for (let i = 0; i < idx; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function lineAtOffset(text, idx) {
  let line = 1;
  for (let i = 0; i < idx && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function stripJsComments(text) {
  let out = '';
  let i = 0;
  let quote = '';
  let esc = false;
  while (i < text.length) {
    const ch = text[i];
    const next = text[i + 1];
    if (quote) {
      out += ch;
      if (esc) esc = false;
      else if (ch === '\\') esc = true;
      else if (ch === quote) quote = '';
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < text.length && text[i] !== '\n') { out += ' '; i += 1; }
      continue;
    }
    if (ch === '/' && next === '*') {
      out += '  ';
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) {
        out += text[i] === '\n' ? '\n' : ' ';
        i += 1;
      }
      if (i < text.length) { out += '  '; i += 2; }
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function extractBalanced(text, startIdx, openCh, closeCh) {
  let depth = 0;
  let quote = '';
  let esc = false;
  for (let i = startIdx; i < text.length; i += 1) {
    const ch = text[i];
    if (quote) {
      if (esc) esc = false;
      else if (ch === '\\') esc = true;
      else if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === openCh) depth += 1;
    else if (ch === closeCh) {
      depth -= 1;
      if (depth === 0) return text.slice(startIdx, i + 1);
    }
  }
  return '';
}

function jsLiteralToJson(expr) {
  let s = expr.trim();
  // Replace single-quoted strings and simple template strings with double-quoted JSON strings
  let out = '';
  let i = 0;
  while (i < s.length) {
    const ch = s[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      const q = ch;
      let val = '';
      i += 1;
      while (i < s.length) {
        const c = s[i];
        if (c === '\\' && i + 1 < s.length) {
          const nxt = s[i + 1];
          if (nxt === "'" && q === "'") val += "'";
          else if (nxt === '`' && q === '`') val += '`';
          else if (nxt === '"') val += '\\"';
          else if (nxt === 'n' || nxt === 'r' || nxt === 't' || nxt === '\\' || nxt === '/' || nxt === 'b' || nxt === 'f') val += '\\' + nxt;
          else val += nxt;
          i += 2;
          continue;
        }
        if (c === q) { i += 1; break; }
        if (c === '"') val += '\\"';
        else if (c === '\n') val += '\\n';
        else if (c === '\r') val += '\\r';
        else val += c;
        i += 1;
      }
      out += `"${val}"`;
      continue;
    }
    out += ch;
    i += 1;
  }
  // Replace process.env.FOO references with quoted string literals so JSON.parse succeeds
  out = out.replace(/\bprocess\.env\.([A-Za-z0-9_]+)\b/g, '"process.env.$1"');
  // Quote unquoted object keys: { foo: or , foo_bar:
  out = out.replace(/([{,]\s*)([A-Za-z_$][A-Za-z0-9_$-]*)(\s*:)/g, '$1"$2"$3');
  // Strip trailing commas
  out = out.replace(/,(\s*[}\]])/g, '$1');
  return JSON.parse(out);
}

function extractArrayBlock(cleanText, keyName) {
  // Prefer method form `async keyName() { return [...] }` before property form `keyName: [...]`
  // so `headers()` does not match the nested `headers: [...]` inside its return value.
  const reFn = new RegExp(`(?:async\\s+)?${keyName}\\s*\\([^)]*\\)\\s*(?::[^\\{]*)?\\{`, 'g');
  let m = reFn.exec(cleanText);
  if (m) {
    const fnStart = m.index + m[0].length - 1;
    const fnBody = extractBalanced(cleanText, fnStart, '{', '}');
    const retIdx = fnBody.indexOf('return');
    if (retIdx >= 0) {
      const bracketIdx = fnBody.indexOf('[', retIdx);
      const braceIdx = fnBody.indexOf('{', retIdx);
      if (bracketIdx >= 0 && (braceIdx < 0 || bracketIdx < braceIdx)) {
        const arr = extractBalanced(fnBody, bracketIdx, '[', ']');
        if (arr) {
          try { return { value: jsLiteralToJson(arr), line: lineAtOffset(cleanText, m.index) }; } catch (e) { /* ignore */ }
        }
      } else if (braceIdx >= 0) {
        const obj = extractBalanced(fnBody, braceIdx, '{', '}');
        if (obj) {
          try { return { value: jsLiteralToJson(obj), line: lineAtOffset(cleanText, m.index) }; } catch (e) { /* ignore */ }
        }
      }
    }
  }
  const reDirect = new RegExp(`\\b${keyName}\\s*:\\s*\\[`, 'g');
  m = reDirect.exec(cleanText);
  if (m) {
    const start = m.index + m[0].length - 1;
    const block = extractBalanced(cleanText, start, '[', ']');
    if (block) {
      try { return { value: jsLiteralToJson(block), line: lineAtOffset(cleanText, m.index) }; } catch (e) { /* fallback */ }
    }
  }
  return null;
}

function extractObjectBlock(cleanText, keyName) {
  const re = new RegExp(`\\b${keyName}\\s*:\\s*\\{`, 'g');
  const m = re.exec(cleanText);
  if (!m) return null;
  const start = m.index + m[0].length - 1;
  const block = extractBalanced(cleanText, start, '{', '}');
  if (!block) return null;
  try {
    return { value: jsLiteralToJson(block), line: lineAtOffset(cleanText, m.index) };
  } catch (e) {
    return null;
  }
}

function extractScalar(cleanText, keyName) {
  const re = new RegExp(`\\b${keyName}\\s*:\\s*(true|false|\\d+|'[^']*'|"[^"]*")`);
  const m = re.exec(cleanText);
  if (!m) return undefined;
  const raw = m[1];
  if (raw === 'true') return true;
  if (raw === 'false') return false;
  if (/^\d+$/.test(raw)) return Number(raw);
  return raw.slice(1, -1);
}

function parseNextConfigText(text, fileName) {
  const clean = stripJsComments(text);
  const data = {};
  const headersBlk = extractArrayBlock(clean, 'headers');
  if (headersBlk && Array.isArray(headersBlk.value)) data.headers = headersBlk.value;

  const redirectsBlk = extractArrayBlock(clean, 'redirects');
  if (redirectsBlk && Array.isArray(redirectsBlk.value)) data.redirects = redirectsBlk.value;

  const rewritesBlk = extractArrayBlock(clean, 'rewrites');
  if (rewritesBlk) {
    if (Array.isArray(rewritesBlk.value)) data.rewrites = rewritesBlk.value;
    else if (rewritesBlk.value && typeof rewritesBlk.value === 'object') {
      data.rewrites = []
        .concat(Array.isArray(rewritesBlk.value.beforeFiles) ? rewritesBlk.value.beforeFiles : [])
        .concat(Array.isArray(rewritesBlk.value.afterFiles) ? rewritesBlk.value.afterFiles : [])
        .concat(Array.isArray(rewritesBlk.value.fallback) ? rewritesBlk.value.fallback : []);
    }
  }

  const imagesBlk = extractObjectBlock(clean, 'images');
  if (imagesBlk && imagesBlk.value) data.images = imagesBlk.value;

  const tsBlk = extractObjectBlock(clean, 'typescript');
  if (tsBlk && tsBlk.value) data.typescript = tsBlk.value;

  const eslintBlk = extractObjectBlock(clean, 'eslint');
  if (eslintBlk && eslintBlk.value) data.eslint = eslintBlk.value;

  const envBlk = extractObjectBlock(clean, 'env');
  if (envBlk && envBlk.value) data.env = envBlk.value;

  const expBlk = extractObjectBlock(clean, 'experimental');
  if (expBlk && expBlk.value) data.experimental = expBlk.value;

  for (const k of ['output', 'basePath', 'reactStrictMode', 'poweredByHeader', 'trailingSlash']) {
    const v = extractScalar(clean, k);
    if (v !== undefined) data[k] = v;
  }

  if (
    !Object.keys(data).length &&
    !/nextConfig|module\.exports|export\s+default/i.test(clean)
  ) {
    throw new Error(`${fileName} does not look like a Next.js config file.`);
  }
  return data;
}

function parseNextVercelConfig(input, fileName = 'vercel.json') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const totalLines = text ? text.split(/\r?\n/).length : 0;
  const isNextConfig = /^next\.config\.(mjs|js|ts)$/i.test(fileName);
  const format = isNextConfig ? 'next.config' : 'vercel.json';

  let data;
  if (isNextConfig) {
    data = parseNextConfigText(text, fileName);
  } else {
    const clean = stripJsonc(text);
    try {
      data = JSON.parse(clean);
    } catch (e) {
      throw new Error(`Invalid JSONC in ${fileName}: ${e.message}`);
    }
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      throw new Error(`${fileName} must contain a JSON object at the top level.`);
    }
  }

  const meta = {
    fileName,
    format,
    framework: String(data.framework || (isNextConfig ? 'nextjs' : '(auto)')),
    output: String(data.output || '(default)'),
    basePath: String(data.basePath || '/'),
    regions: Array.isArray(data.regions) ? data.regions.map(String) : [],
    cleanUrls: data.cleanUrls === undefined ? null : !!data.cleanUrls,
    trailingSlash: data.trailingSlash === undefined ? null : !!data.trailingSlash,
    reactStrictMode: data.reactStrictMode === undefined ? null : !!data.reactStrictMode,
    poweredByHeader: data.poweredByHeader === undefined ? null : !!data.poweredByHeader,
    ignoreBuildErrors: !!(data.typescript && data.typescript.ignoreBuildErrors),
    ignoreDuringBuilds: !!(data.eslint && data.eslint.ignoreDuringBuilds),
  };

  // Routes, rewrites, redirects
  const routes = [];
  if (Array.isArray(data.routes)) {
    for (const r of data.routes) {
      if (!r || typeof r !== 'object') continue;
      const src = String(r.src || r.source || '');
      const dest = String(r.dest || r.destination || (r.status ? `HTTP ${r.status}` : ''));
      routes.push({
        type: 'route',
        source: src || '(any)',
        destination: dest || '(passthrough)',
        status: r.status ? String(r.status) : '',
        line: findLine(text, src || dest),
        raw: JSON.stringify(r),
      });
    }
  }
  if (Array.isArray(data.rewrites)) {
    for (const r of data.rewrites) {
      if (!r || typeof r !== 'object') continue;
      const src = String(r.source || '');
      const dest = String(r.destination || '');
      routes.push({
        type: 'rewrite',
        source: src,
        destination: dest,
        status: '200',
        line: findLine(text, src || dest),
        raw: JSON.stringify(r),
      });
    }
  }
  if (Array.isArray(data.redirects)) {
    for (const r of data.redirects) {
      if (!r || typeof r !== 'object') continue;
      const src = String(r.source || '');
      const dest = String(r.destination || '');
      const status = r.statusCode ? String(r.statusCode) : (r.permanent ? '308' : '307');
      routes.push({
        type: 'redirect',
        source: src,
        destination: dest,
        status,
        line: findLine(text, src || dest),
        raw: JSON.stringify(r),
      });
    }
  }

  // Headers
  const headers = [];
  if (Array.isArray(data.headers)) {
    for (const rule of data.headers) {
      if (!rule || typeof rule !== 'object') continue;
      const source = String(rule.source || '/(.*)');
      const list = Array.isArray(rule.headers) ? rule.headers : [];
      for (const h of list) {
        if (!h || typeof h !== 'object') continue;
        const key = String(h.key || '').trim();
        const value = String(h.value || '').trim();
        if (!key) continue;
        headers.push({
          source,
          key,
          value,
          line: findLine(text, key),
        });
      }
    }
  }

  // Crons
  const crons = [];
  if (Array.isArray(data.crons)) {
    for (const c of data.crons) {
      if (!c || typeof c !== 'object') continue;
      const p = String(c.path || '');
      const schedule = String(c.schedule || '');
      crons.push({
        path: p,
        schedule,
        line: findLine(text, p || schedule),
      });
    }
  }

  // Images
  const images = [];
  if (data.images && typeof data.images === 'object') {
    if (Array.isArray(data.images.remotePatterns)) {
      for (const rp of data.images.remotePatterns) {
        if (!rp || typeof rp !== 'object') continue;
        const host = String(rp.hostname || '');
        const proto = String(rp.protocol || 'https');
        const pathname = String(rp.pathname || '/**');
        images.push({
          kind: 'remotePattern',
          hostname: host,
          protocol: proto,
          pathname,
          line: findLine(text, host || 'remotePatterns'),
          raw: JSON.stringify(rp),
        });
      }
    }
    if (Array.isArray(data.images.domains)) {
      for (const dom of data.images.domains) {
        const host = String(dom || '');
        images.push({
          kind: 'domain',
          hostname: host,
          protocol: 'https',
          pathname: '/**',
          line: findLine(text, host),
          raw: JSON.stringify(host),
        });
      }
    }
  }

  // Functions (vercel.json)
  const functions = [];
  if (data.functions && typeof data.functions === 'object' && !Array.isArray(data.functions)) {
    for (const [pattern, cfg] of Object.entries(data.functions)) {
      functions.push({
        pattern,
        memory: cfg && cfg.memory ? String(cfg.memory) : '(default)',
        maxDuration: cfg && cfg.maxDuration ? String(cfg.maxDuration) : '(default)',
        runtime: cfg && cfg.runtime ? String(cfg.runtime) : '(default)',
        line: findLine(text, pattern),
        raw: JSON.stringify(cfg),
      });
    }
  }

  // Env vars
  const envs = [];
  const collectEnv = (obj, scope) => {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return;
    for (const [key, val] of Object.entries(obj)) {
      envs.push({
        scope,
        key,
        value: String(val == null ? '' : val),
        line: findLine(text, key),
      });
    }
  };
  collectEnv(data.env, 'env');
  if (data.build && typeof data.build === 'object') collectEnv(data.build.env, 'build.env');

  // Security-header scorecard
  const headerByLower = new Map();
  for (const h of headers) {
    const lk = h.key.toLowerCase();
    if (!headerByLower.has(lk)) headerByLower.set(lk, []);
    headerByLower.get(lk).push(h);
  }
  const scorecard = SECURITY_HEADERS.map((sh) => {
    const matches = headerByLower.get(sh.key.toLowerCase()) || [];
    if (!matches.length) {
      return {
        header: sh.key,
        short: sh.short,
        status: 'missing',
        value: '(not set)',
        source: '-',
        recommended: sh.recommended,
      };
    }
    const first = matches[0];
    let status = 'present';
    if (sh.key === 'Content-Security-Policy' && /'unsafe-eval'|'unsafe-inline'|\*/i.test(first.value)) {
      status = 'weak';
    }
    return {
      header: sh.key,
      short: sh.short,
      status,
      value: first.value,
      source: first.source,
      recommended: sh.recommended,
    };
  });

  // Static findings
  const findings = [];
  const addFinding = (severity, category, rule, line, target, message) => {
    findings.push({ severity, category, rule, line: line || 1, target, message });
  };

  // 1. Wildcard images.remotePatterns or domains
  for (const img of images) {
    if (img.hostname === '**' || img.hostname === '*' || img.hostname === '*.*') {
      addFinding(
        'error',
        'images',
        'wildcard-remote-patterns',
        img.line,
        `images.${img.kind}`,
        `Wildcard image hostname "${img.hostname}" allows Next.js Image Optimization to proxy arbitrary external hosts (SSRF / bandwidth abuse risk).`,
      );
    }
  }

  // 2. Open CORS wildcard
  for (const h of headers) {
    if (h.key.toLowerCase() === 'access-control-allow-origin' && h.value.trim() === '*') {
      addFinding(
        'error',
        'headers',
        'open-cors-wildcard',
        h.line,
        `${h.source} (${h.key})`,
        `Open CORS policy "Access-Control-Allow-Origin: *" on "${h.source}". Restrict allowed origins to trusted domains.`,
      );
    }
    if (h.key.toLowerCase() === 'content-security-policy' && /'unsafe-eval'|'unsafe-inline'/i.test(h.value)) {
      addFinding(
        'warning',
        'headers',
        'unsafe-csp-directive',
        h.line,
        `${h.source} (${h.key})`,
        `Content-Security-Policy contains 'unsafe-inline' or 'unsafe-eval', which weakens XSS protection.`,
      );
    }
  }

  // 3. Missing core security headers (CSP, HSTS, X-Frame-Options)
  const coreMissing = scorecard.filter((s) =>
    ['Content-Security-Policy', 'Strict-Transport-Security', 'X-Frame-Options'].includes(s.header) && s.status === 'missing'
  );
  if (coreMissing.length > 0) {
    addFinding(
      'warning',
      'headers',
      'missing-security-headers',
      findLine(text, 'headers'),
      'headers',
      `Missing recommended security headers: ${coreMissing.map((c) => c.header).join(', ')}.`,
    );
  }

  // 4. ignoreBuildErrors / ignoreDuringBuilds
  if (meta.ignoreBuildErrors) {
    addFinding(
      'error',
      'build',
      'ignore-build-errors',
      findLine(text, 'ignoreBuildErrors'),
      'typescript.ignoreBuildErrors',
      'typescript.ignoreBuildErrors is true: production builds will succeed despite TypeScript type errors.',
    );
  }
  if (meta.ignoreDuringBuilds) {
    addFinding(
      'error',
      'build',
      'ignore-during-builds',
      findLine(text, 'ignoreDuringBuilds'),
      'eslint.ignoreDuringBuilds',
      'eslint.ignoreDuringBuilds is true: ESLint checks are bypassed during production builds.',
    );
  }

  // 5. Plaintext secrets in env / build.env
  for (const e of envs) {
    if (SECRET_KEY_RE.test(e.key) && e.value && !SAFE_REF_RE.test(e.value)) {
      addFinding(
        'error',
        'env',
        'plaintext-env-secret',
        e.line,
        `${e.scope}.${e.key}`,
        `Plaintext secret value in ${e.scope}.${e.key}. Use Vercel Environment Variables or @secret references instead of committing secrets.`,
      );
    }
  }

  // Build rows for table
  const rows = [];
  let idx = 0;
  const pushRow = (r) => {
    idx += 1;
    const rowFindings = findings.filter((f) => f.target === r.matchTarget || (r.matchLine && f.line === r.line && f.category === r.kind));
    const errorCount = rowFindings.filter((f) => f.severity === 'error').length;
    const warningCount = rowFindings.filter((f) => f.severity === 'warning').length;
    rows.push({
      index: idx,
      line: r.line || 1,
      kind: r.kind,
      section: r.section,
      name: r.name,
      signature: r.signature,
      badge: r.badge || '',
      risk: errorCount ? `${errorCount} error(s)` : (warningCount ? `${warningCount} warning(s)` : 'OK'),
      errorCount,
      warningCount,
      raw: r.raw || '',
      attrs: r.attrs || [],
      findings: rowFindings,
    });
  };

  pushRow({
    line: 1,
    kind: 'build',
    section: 'config',
    name: meta.fileName,
    signature: `format=${meta.format} framework=${meta.framework} output=${meta.output} regions=${meta.regions.join(',') || '(default)'}`,
    badge: meta.format,
    matchTarget: meta.ignoreBuildErrors ? 'typescript.ignoreBuildErrors' : (meta.ignoreDuringBuilds ? 'eslint.ignoreDuringBuilds' : 'config'),
    raw: JSON.stringify(meta, null, 2),
    attrs: [
      { key: 'Format', value: meta.format },
      { key: 'Framework', value: meta.framework },
      { key: 'Output', value: meta.output },
      { key: 'Regions', value: meta.regions.join(', ') || '(default)' },
      { key: 'ignoreBuildErrors', value: String(meta.ignoreBuildErrors) },
      { key: 'ignoreDuringBuilds', value: String(meta.ignoreDuringBuilds) },
    ],
  });

  for (const r of routes) {
    pushRow({
      line: r.line,
      kind: 'route',
      section: r.type,
      name: r.source,
      signature: `-> ${r.destination}${r.status ? ` (${r.status})` : ''}`,
      badge: r.type,
      matchTarget: r.source,
      raw: r.raw,
      attrs: [
        { key: 'Type', value: r.type },
        { key: 'Source', value: r.source },
        { key: 'Destination', value: r.destination },
        { key: 'Status', value: r.status || '(default)' },
      ],
    });
  }

  for (const h of headers) {
    pushRow({
      line: h.line,
      kind: 'header',
      section: h.source,
      name: h.key,
      signature: h.value,
      badge: h.source,
      matchTarget: `${h.source} (${h.key})`,
      raw: `${h.key}: ${h.value}`,
      attrs: [
        { key: 'Source Pattern', value: h.source },
        { key: 'Header', value: h.key },
        { key: 'Value', value: h.value },
      ],
    });
  }

  for (const c of crons) {
    pushRow({
      line: c.line,
      kind: 'cron',
      section: 'crons',
      name: c.path,
      signature: c.schedule,
      badge: 'cron',
      matchTarget: c.path,
      raw: JSON.stringify(c),
      attrs: [
        { key: 'Path', value: c.path },
        { key: 'Schedule', value: c.schedule },
      ],
    });
  }

  for (const img of images) {
    pushRow({
      line: img.line,
      kind: 'image',
      section: `images.${img.kind}`,
      name: img.hostname,
      signature: `${img.protocol}://${img.hostname}${img.pathname}`,
      badge: img.kind,
      matchTarget: `images.${img.kind}`,
      raw: img.raw,
      attrs: [
        { key: 'Kind', value: img.kind },
        { key: 'Protocol', value: img.protocol },
        { key: 'Hostname', value: img.hostname },
        { key: 'Pathname', value: img.pathname },
      ],
    });
  }

  for (const fn of functions) {
    pushRow({
      line: fn.line,
      kind: 'function',
      section: 'functions',
      name: fn.pattern,
      signature: `memory=${fn.memory} maxDuration=${fn.maxDuration}`,
      badge: 'fn',
      matchTarget: fn.pattern,
      raw: fn.raw,
      attrs: [
        { key: 'Pattern', value: fn.pattern },
        { key: 'Memory', value: fn.memory },
        { key: 'Max Duration', value: fn.maxDuration },
        { key: 'Runtime', value: fn.runtime },
      ],
    });
  }

  for (const e of envs) {
    const masked = SECRET_KEY_RE.test(e.key) && !SAFE_REF_RE.test(e.value)
      ? `${e.value.slice(0, 4)}*** (plaintext)`
      : e.value;
    pushRow({
      line: e.line,
      kind: 'env',
      section: e.scope,
      name: e.key,
      signature: masked,
      badge: e.scope,
      matchTarget: `${e.scope}.${e.key}`,
      raw: `${e.key}=${masked}`,
      attrs: [
        { key: 'Scope', value: e.scope },
        { key: 'Variable', value: e.key },
        { key: 'Value', value: masked },
      ],
    });
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;
  const presentCore = scorecard.filter((s) => s.status === 'present').length;

  return {
    meta,
    totalLines,
    routes,
    headers,
    crons,
    images,
    functions,
    envs,
    scorecard,
    findings,
    rows,
    stats: {
      rowCount: rows.length,
      routeCount: routes.length,
      headerCount: headers.length,
      cronCount: crons.length,
      imageCount: images.length,
      functionCount: functions.length,
      envCount: envs.length,
      regionCount: meta.regions.length,
      scorecardPresent: presentCore,
      scorecardTotal: scorecard.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const lines = [
    '# Next.js & Vercel Security, Routing and Build-Safety Audit',
    '',
    `Generated offline for ${entries.length} configuration file(s).`,
    '',
  ];
  for (const { fileName, parsed } of entries) {
    const s = parsed.stats;
    lines.push(`## ${fileName}`);
    lines.push('');
    lines.push(`- Format: \`${parsed.meta.format}\``);
    lines.push(`- Framework: \`${parsed.meta.framework}\` | Output: \`${parsed.meta.output}\` | Regions: \`${parsed.meta.regions.join(', ') || '(default)'}\``);
    lines.push(`- Routes/Rewrites/Redirects: **${s.routeCount}** | Headers: **${s.headerCount}** | Crons: **${s.cronCount}** | Images: **${s.imageCount}** | Env: **${s.envCount}**`);
    lines.push(`- Security Header Scorecard: **${s.scorecardPresent}/${s.scorecardTotal}** present`);
    lines.push(`- Static Findings: **${s.findingErrors} error(s)**, **${s.findingWarnings} warning(s)**`);
    lines.push('');
    lines.push('### Security Header Scorecard');
    lines.push('');
    lines.push('| Header | Status | Value |');
    lines.push('| --- | --- | --- |');
    for (const sc of parsed.scorecard) {
      lines.push(`| \`${sc.header}\` | ${sc.status.toUpperCase()} | \`${sc.value.replace(/\|/g, '\\|')}\` |`);
    }
    lines.push('');
    if (parsed.findings.length) {
      lines.push('### Static Findings');
      lines.push('');
      lines.push('| Severity | Rule | Line | Target | Message |');
      lines.push('| --- | --- | ---: | --- | --- |');
      for (const f of parsed.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.line} | \`${f.target}\` | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      lines.push('');
    } else {
      lines.push('No static security or build-safety findings.');
      lines.push('');
    }
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lines = [
    `# Next.js / Vercel Config Diff: ${leftName} vs ${rightName}`,
    '',
    '## Summary',
    '',
    '| Metric | ' + leftName + ' | ' + rightName + ' |',
    '| --- | --- | --- |',
    `| Format | \`${left.meta.format}\` | \`${right.meta.format}\` |`,
    `| Framework | \`${left.meta.framework}\` | \`${right.meta.framework}\` |`,
    `| Regions | \`${left.meta.regions.join(', ') || '(default)'}\` | \`${right.meta.regions.join(', ') || '(default)'}\` |`,
    `| Routes / Rewrites / Redirects | ${left.stats.routeCount} | ${right.stats.routeCount} |`,
    `| Headers | ${left.stats.headerCount} | ${right.stats.headerCount} |`,
    `| Crons | ${left.stats.cronCount} | ${right.stats.cronCount} |`,
    `| Images | ${left.stats.imageCount} | ${right.stats.imageCount} |`,
    `| Static Findings | ${left.findings.length} | ${right.findings.length} |`,
    '',
  ];

  const diffSet = (title, aItems, bItems) => {
    const aSet = new Set(aItems);
    const bSet = new Set(bItems);
    const added = bItems.filter((x) => !aSet.has(x));
    const removed = aItems.filter((x) => !bSet.has(x));
    lines.push(`## ${title}`);
    lines.push('');
    if (!added.length && !removed.length) {
      lines.push('No differences.');
    } else {
      for (const x of added) lines.push(`- Added: \`${x}\``);
      for (const x of removed) lines.push(`- Removed: \`${x}\``);
    }
    lines.push('');
  };

  diffSet(
    'Route / Rewrite / Redirect Changes',
    left.routes.map((r) => `${r.type}: ${r.source} -> ${r.destination}`),
    right.routes.map((r) => `${r.type}: ${r.source} -> ${r.destination}`),
  );
  diffSet(
    'Header Changes',
    left.headers.map((h) => `${h.source} | ${h.key}: ${h.value}`),
    right.headers.map((h) => `${h.source} | ${h.key}: ${h.value}`),
  );
  diffSet(
    'Cron Changes',
    left.crons.map((c) => `${c.path} (${c.schedule})`),
    right.crons.map((c) => `${c.path} (${c.schedule})`),
  );
  diffSet(
    'Finding Changes',
    left.findings.map((f) => `${f.severity}:${f.rule}:${f.target}`),
    right.findings.map((f) => `${f.severity}:${f.rule}:${f.target}`),
  );
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildRouteMapCsv(parsed) {
  const out = ['Category,Section,Name,Value,Status,Line'];
  for (const r of parsed.rows) {
    out.push([r.kind, r.section, r.name, r.signature, r.risk, r.line].map(csvCell).join(','));
  }
  return out.join('\n') + '\n';
}

function buildRouteMapMarkdown(parsed, fileName) {
  const lines = [
    `# Route, Header and Cron Inventory: ${fileName}`,
    '',
    '## Routes, Rewrites & Redirects',
    '',
    '| Type | Source | Destination | Status | Line |',
    '| --- | --- | --- | --- | ---: |',
  ];
  if (parsed.routes.length) {
    for (const r of parsed.routes) {
      lines.push(`| ${r.type} | \`${r.source}\` | \`${r.destination}\` | ${r.status || '-'} | ${r.line} |`);
    }
  } else {
    lines.push('| - | (none) | - | - | - |');
  }
  lines.push('', '## Security Headers', '', '| Source | Header | Value | Line |', '| --- | --- | --- | ---: |');
  if (parsed.headers.length) {
    for (const h of parsed.headers) {
      lines.push(`| \`${h.source}\` | \`${h.key}\` | \`${h.value.replace(/\|/g, '\\|')}\` | ${h.line} |`);
    }
  } else {
    lines.push('| - | (none) | - | - |');
  }
  lines.push('', '## Crons', '', '| Path | Schedule | Line |', '| --- | --- | ---: |');
  if (parsed.crons.length) {
    for (const c of parsed.crons) {
      lines.push(`| \`${c.path}\` | \`${c.schedule}\` | ${c.line} |`);
    }
  } else {
    lines.push('| (none) | - | - |');
  }
  lines.push('');
  return lines.join('\n');
}

module.exports = {
  parseNextVercelConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildRouteMapCsv,
  buildRouteMapMarkdown,
};
