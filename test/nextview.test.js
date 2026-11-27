'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseNextVercelConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildRouteMapMarkdown,
  buildRouteMapCsv,
} = require('../src/nextview');
const { NextVercelViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const vercelSample = fs.readFileSync(path.join(__dirname, '..', 'samples', 'vercel.json'), 'utf8');
const nextSample = fs.readFileSync(path.join(__dirname, '..', 'samples', 'next.config.mjs'), 'utf8');
const cleanSample = fs.readFileSync(path.join(__dirname, '..', 'samples', 'clean.vercel.json'), 'utf8');

test('parseNextVercelConfig parses vercel.json routes, headers, crons, functions, regions and env', () => {
  const p = parseNextVercelConfig(vercelSample, 'vercel.json');
  assert.equal(p.meta.format, 'vercel.json');
  assert.equal(p.meta.framework, 'nextjs');
  assert.deepEqual(p.meta.regions, ['iad1', 'sfo1']);
  assert.equal(p.routes.length, 2);
  assert.equal(p.headers.length, 2);
  assert.equal(p.crons.length, 1);
  assert.equal(p.functions.length, 1);
  assert.equal(p.envs.length, 2);

  const rules = new Set(p.findings.map((f) => f.rule));
  assert.ok(rules.has('open-cors-wildcard'));
  assert.ok(rules.has('missing-security-headers'));
  assert.ok(rules.has('plaintext-env-secret'));
});

test('parseNextVercelConfig parses next.config.mjs statically and catches wildcard images, build ignores and unsafe CSP', () => {
  const p = parseNextVercelConfig(nextSample, 'next.config.mjs');
  assert.equal(p.meta.format, 'next.config');
  assert.equal(p.meta.output, 'standalone');
  assert.equal(p.meta.ignoreBuildErrors, true);
  assert.equal(p.meta.ignoreDuringBuilds, true);
  assert.equal(p.images.length, 1);
  assert.equal(p.routes.length, 1);
  assert.equal(p.headers.length, 1);

  const rules = new Set(p.findings.map((f) => f.rule));
  assert.ok(rules.has('wildcard-remote-patterns'));
  assert.ok(rules.has('ignore-build-errors'));
  assert.ok(rules.has('ignore-during-builds'));
  assert.ok(rules.has('unsafe-csp-directive'));
  assert.ok(rules.has('plaintext-env-secret'));
});

test('clean.vercel.json produces zero static findings and 6/6 security headers', () => {
  const p = parseNextVercelConfig(cleanSample, 'clean.vercel.json');
  assert.equal(p.findings.length, 0);
  assert.equal(p.stats.scorecardPresent, 6);
  assert.equal(p.stats.findingErrors, 0);
  assert.equal(p.stats.findingWarnings, 0);
});

test('NextVercelViewModel filters by kind, findings and text', () => {
  const p = parseNextVercelConfig(vercelSample, 'vercel.json');
  const vm = new NextVercelViewModel(p, 'vercel.json', vercelSample.length);
  assert.equal(vm.totalCount(), p.rows.length);
  assert.equal(vm.setFilter({ kind: 'route' }), 2);
  assert.equal(vm.setFilter({ kind: 'header' }), 2);
  assert.equal(vm.setFilter({ kind: 'cron' }), 1);
  assert.ok(vm.setFilter({ kind: 'findings' }) >= 2);
  assert.ok(vm.setFilter({ text: 'cleanup' }) >= 1);
  const d = vm.detail(1);
  assert.ok(d && d.name && Array.isArray(d.attrs));
});

test('audit, diff, and route map Markdown/CSV builders produce valid output', () => {
  const left = parseNextVercelConfig(vercelSample, 'vercel.json');
  const right = parseNextVercelConfig(cleanSample, 'clean.vercel.json');
  const audit = buildAuditMarkdown([{ fileName: 'vercel.json', parsed: left }]);
  assert.ok(audit.includes('# Next.js & Vercel Security, Routing and Build-Safety Audit'));
  assert.ok(audit.includes('open-cors-wildcard'));

  const diff = buildDiffMarkdown('vercel.json', left, 'clean.vercel.json', right);
  assert.ok(diff.includes('Header Changes'));
  assert.ok(diff.includes('Strict-Transport-Security'));

  const md = buildRouteMapMarkdown(left, 'vercel.json');
  assert.ok(md.includes('## Routes, Rewrites & Redirects'));
  assert.ok(md.includes('/api/cron/cleanup'));

  const csv = buildRouteMapCsv(left);
  assert.ok(csv.startsWith('Category,Section,Name,Value,Status,Line\n'));
  assert.ok(csv.includes('Access-Control-Allow-Origin'));
});

test('editorHtml enforces strict CSP with nonce', () => {
  const c = csp('vscode-webview:', 'abc123');
  assert.ok(c.includes("default-src 'none'"));
  assert.ok(c.includes("script-src 'nonce-abc123'"));
  const html = editorHtml({ cspSource: 'vscode-webview:', script: 'v.js', styleUri: 'v.css', title: 'vercel.json', nonce: 'abc123' });
  assert.ok(html.includes('nonce="abc123"'));
  assert.ok(html.includes('zovoNextview.getPro'));
});
