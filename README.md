# PhishGuard

PhishGuard is a beginner-friendly website that checks a pasted URL for common warning signs. It gives a risk score, a verdict, the reasons for the score, and a safety recommendation.

## Features

- Checks URL text without visiting or downloading anything from the submitted website.
- Normalizes supported URLs and blocks local or private network addresses.
- Shows a score from 0 to 100, a verdict, confidence, evidence, and recommendations.
- Saves anonymous scan history in PostgreSQL with Prisma when the database is available.
- Reuses a recent scan for the same normalized URL and shows the latest ten scans for this browser.
- Checks Upstash Redis before PostgreSQL and shares a 20-scans-per-minute limit.
- Keeps website content classification separate as a later-stage feature.
- Includes a small in-memory API rate limit.

## How it works

1. Paste a URL and choose **Analyze**.
2. The server validates and normalizes the URL, then calculates its SHA-256 hash.
3. Simple rules look for patterns such as HTTP, a URL shortener, a suspicious word, or a brand lookalike.
4. The rules add points to make a score. A result is an estimate, not proof that a website is safe or harmful.

PhishGuard does **not** make a network request to the submitted URL in this stage.

## Run on Windows

Install Node.js 20.19 or newer (or 22.12 or newer, or 24 or newer), then open PowerShell in this folder:

```powershell
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000).

## Stage 2: Neon database and scan history

1. Create a PostgreSQL project in [Neon](https://neon.tech/) and copy its connection string.
2. Put the connection string in the `DATABASE_URL` line in `.env`. Keep `.env` private; it is ignored by Git.
3. If `DATABASE_URL` uses Neon’s `-pooler` host, also put the direct (non-pooler) connection string in `DIRECT_URL` for Prisma migrations. The app uses `DATABASE_URL`; Prisma uses `DIRECT_URL` when it is set.
4. Install dependencies and generate Prisma’s client:

   ```powershell
   npm install
   npm run db:generate
   ```

5. Create the first database tables:

   ```powershell
   npm run db:migrate -- --name init_scan
   ```

6. Start the app with `npm run dev`. Use `npm run db:studio` if you want to view saved records.

PhishGuard stores submitted and normalized URLs, the URL hash, scan results, and a random anonymous visitor ID. It does not store IP addresses. Scan history is grouped by a private browser cookie, not by a login. You can clear your own saved history from the page.

**Privacy:** submitted URLs may contain private tokens or other sensitive information. Do not scan private links.

## Stage 3: Upstash Redis cache and shared rate limit

1. Create a Redis database in [Upstash](https://console.upstash.com/redis).
2. Copy its REST URL and REST token into the matching placeholder lines in `.env`.
3. Set `RATE_LIMIT_SALT` to a long, random value. Keep all three values private and do not commit `.env`.
4. Start the app with `npm run dev`. If Redis is missing or unavailable, scans use PostgreSQL and rate limiting falls back to the in-memory limit.

The scan and rate-limit flow is:

```text
POST /api/scan
  -> shared rate limit (in-memory fallback if Redis is unavailable)
  -> Redis scan cache
  -> PostgreSQL recent scan
  -> fresh security scan
```

Redis keeps only scan results for up to 24 hours. Raw IP addresses are never stored; the rate limiter uses a salted SHA-256 hash of the client IP.

Run the checks:

```powershell
npm run lint
npm run test
npm run build
```

## Project folders

- `src/app` — the home page and the `/api/scan` endpoint.
- `src/components` — the URL form and the two separate result cards.
- `src/lib/url` — URL validation and normalization.
- `src/lib/engines/security` — security rules, brand names, and scoring.
- `src/lib/engines/content` — placeholder for future content classification.
- `tests` — URL validation, scoring, and mocked scan, cache, and rate-limit tests.

## Security notes

- Do not paste private or sensitive URLs into a public demo.
- Local/private network hosts are rejected to prepare for possible deep scanning later.
- Brand and URL rules are simple clues and may miss threats or flag safe sites.
- If Upstash is unavailable, the in-memory rate-limit fallback resets when the server restarts and is not shared across instances.
- Future scanning must keep protections against server-side request forgery (SSRF).

## Disclaimer

This is an automated estimate based on the URL text only. It is not a guarantee and is not a substitute for security software or careful judgment.

## Roadmap

1. **Stage 1:** URL analysis MVP (this stage).
2. **Stage 2:** PostgreSQL and Prisma scan history (this stage).
3. **Stage 3:** Redis cache and shared rate limits (this stage).
4. **Stage 4:** Threat intelligence APIs.
5. **Stage 5:** Deep scan with Playwright and content classification.
6. **Stage 6:** Accounts, admin tools, Docker, and CI.

## License

This project is released under the MIT License. See [LICENSE](./LICENSE).
