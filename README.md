# Next.js & Vercel Config Audit for VS Code

Inspect `vercel.json`, `next.config.mjs`, `next.config.js` and `next.config.ts` files in VS Code without running the Vercel CLI, starting a Next.js dev server, or calling any cloud service. Deployment configs often hide wildcard `images.remotePatterns: "**"`, missing `Content-Security-Policy` or `Strict-Transport-Security` headers, open `Access-Control-Allow-Origin: *` rules, `ignoreBuildErrors: true` or `ignoreDuringBuilds: true`, or plaintext secrets in `env`. This extension parses both JSONC `vercel.json` and JS/TS `next.config.*` files locally in plain JavaScript with zero network calls.

![Next.js & Vercel Config Audit showing routes, rewrites, redirects, security headers, CSP scorecard, crons, images, regions, and static security findings](images/screenshot.png)

## What it opens

- `vercel.json` files (JSON with comments and trailing commas supported).
- `next.config.mjs`, `next.config.js` and `next.config.ts` files (parsed statically without executing code).
- Any matching file via the Command Palette or Explorer context menu (Open in Next.js & Vercel Config Audit).
- Nothing to install, no Vercel CLI or Next.js runtime invoked, no cloud or network calls.

## The free part

- Config summary bar: shows config format, framework or output mode, regions, line count, and counts for routes, rewrites, redirects, headers, crons, image patterns and env entries.
- Structured explorer: searchable, filterable table covering routes, rewrites, redirects, headers, crons, image remote patterns, regions, build flags and environment variables.
- Dedicated tabs for Routes / Rewrites / Crons, Security Headers & CSP Scorecard (`X-Frame-Options`, `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), and Static Findings.
- Static security findings: flags wildcard `images.remotePatterns` (`**` or `*`), missing security headers, open CORS `*`, `typescript.ignoreBuildErrors: true`, `eslint.ignoreDuringBuilds: true`, unsafe CSP directives, and plaintext secrets in `env`.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown Next.js and Vercel security header, routing and build-safety audit for one file or a folder, compare two `vercel.json` or `next.config.*` files in Markdown, or export Markdown and CSV redirects, rewrites, headers and cron inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Reading a long `vercel.json` or `next.config.mjs` in plain text makes it easy to miss a wildcard `remotePatterns` entry, an open CORS header on `/api/*`, `ignoreBuildErrors: true`, or a missing `Strict-Transport-Security` header. A local inspector puts the routes, headers scorecard, crons, image rules and security findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-nextjs-vercel-viewer/](https://vscode.zovo.one/extensions/zovo-nextjs-vercel-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
