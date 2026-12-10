# PhishGuard

PhishGuard is a beginner-friendly website that checks a pasted URL for common warning signs. It gives a risk score, a verdict, the reasons for the score, and a safety recommendation.

## Features

- Checks URL text without visiting the submitted website in a quick scan.
- Normalizes supported URLs and blocks local or private network addresses.
- Shows a score from 0 to 100, a verdict, confidence, evidence, and recommendations.
- Saves anonymous scan history in PostgreSQL with Prisma when the database is available.
- Reuses a recent scan for the same normalized URL and shows the latest ten scans for this browser.
- Checks Upstash Redis before PostgreSQL and shares a 20-scans-per-minute limit.
- Checks threat-intelligence providers without opening the submitted website.
- Offers an optional safe HTML-only Deep Scan with separate rate and cooldown limits.
- Adds optional Deep Scan website content classification after page inspection.
- Includes a small in-memory API rate limit.

## How it works

1. Paste a URL and choose **Analyze**.
2. The server validates and normalizes the URL, then calculates its SHA-256 hash.
3. Simple rules look for patterns such as HTTP, a URL shortener, a suspicious word, or a brand lookalike.
4. Available threat-intelligence providers check the cleaned URL in parallel.
5. Deep Scan is optional; when selected, the server safely downloads HTML after the URL and provider checks.
6. PhishGuard combines rule, provider, and optional page evidence. A result is an estimate, not proof that a website is safe or harmful.

Quick scans do not open the submitted website. For threat-list checks, the cleaned URL is sent to Google Safe Browsing, URLhaus, and VirusTotal. OpenPhish's feed is downloaded by the server and checked locally.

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
  -> optional safe page download and analysis
```

Redis keeps only scan results for up to 24 hours. Raw IP addresses are never stored; the rate limiter uses a salted SHA-256 hash of the client IP.

## Stage 4: Threat intelligence checks

The provider keys are server-only. Put them in `.env` using the placeholder names in `.env.example`. Never use a `NEXT_PUBLIC_` prefix or share `.env`.

1. **Google Safe Browsing:** In the [Google Cloud Console](https://console.cloud.google.com/), create or select a project, enable the Safe Browsing API, create an API key, and set `GOOGLE_SAFE_BROWSING_API_KEY`. Google provides the API without charge for non-commercial use; its default quota depends on the project.
2. **URLhaus:** Create an account in the [abuse.ch Authentication Portal](https://auth.abuse.ch/), obtain an Auth-Key, and set `ABUSECH_AUTH_KEY`. The community API is free under its fair-use rules; commercial use may need a paid plan.
3. **VirusTotal:** Create an account at [VirusTotal](https://www.virustotal.com/) and copy your API key from the account page into `VIRUSTOTAL_API_KEY`. PhishGuard only looks up existing reports and never submits a URL for scanning. It applies a shared limit of 4 checks per minute and 450 per day; without Redis, the per-minute limit is kept in memory.
4. **OpenPhish:** No key is needed. PhishGuard downloads the [Community Feed](https://openphish.com/phishing_feeds.html) at most every 12 hours and checks the exact URL locally. The community feed is limited and its terms permit personal, academic, or independent research that does not support an organization's business operations.

After Stage 2 has created the database tables, apply the new column and regenerate Prisma's client:

```powershell
npm run db:migrate -- --name add_threat_intel
npm run db:generate
```

Before sharing, PhishGuard removes any `user:password@` part and fragment from the URL. Google Safe Browsing receives it in a JSON lookup request, URLhaus receives it in the `url` form field, and VirusTotal receives its unpadded base64url form as a report lookup ID. PhishGuard never uploads a URL to VirusTotal for a new scan. OpenPhish receives no individual submitted URL; its text feed is downloaded to the server and checked locally. A missing key skips that provider, and a slow or unavailable provider does not stop a scan.

Free-plan notes from the providers:

- Google Safe Browsing is non-commercial and has a project-specific quota.
- URLhaus Community is free under fair use; its commercial API may require a paid subscription.
- VirusTotal API keys are subject to the provider's public API limits; PhishGuard uses the lower limits above.
- OpenPhish Community is refreshed every 12 hours and is limited; its terms restrict use to non-commercial personal or research activity.

**These free tiers are for non-commercial use. A commercial product needs paid plans or other providers.**

Google-listed results include Google's required advisory attribution. No-match results can still miss a threat or incorrectly flag a safe URL.

## Stage 5A: Safe Page Inspector

Select **Deep scan (safely visits the page)** to download a small amount of HTML and check for visible warning signs. The server parses the HTML as text only: it does not run JavaScript, open a browser, or show the downloaded page in the app. A quick scan does not visit the submitted website.

The inspector checks the destination before every connection and redirect. It rejects private and special IP addresses, including addresses that resolve to them, and checks DNS again at connection time to help prevent DNS rebinding. It follows redirects manually, allows only HTTP/HTTPS on ports 80 or 443, stops after five redirects, reads no more than 1 MB, and has an 8-second total time limit. Deep scans are limited to five per minute per client and the same URL can only be deeply scanned once every ten minutes.

Only small derived facts and page warning rules are saved with scan history and Redis results. Downloaded HTML and extracted visible text are kept only in memory while the server analyzes the page; they are not saved or sent to the browser. The browser shows the page title and safe summary facts as plain text.

**Never deploy this without the network safety rules.**

If inspection fails or a response is not HTML, PhishGuard keeps the URL and threat-intelligence scan result and marks page inspection unavailable or not HTML.

Run the checks:

```powershell
npm run lint
npm run test
npm run build
```

## Stage 5B: Website Content Classification

Deep Scan can classify a downloaded HTML page as **Clear**, **Possible**, **Likely**, or **Not checked** for adult content, violence, hate, harassment or offensive language, gambling, drugs, and other sensitive content. A simple local word list checks some categories. When `OPENAI_API_KEY` is set, PhishGuard also sends the page title and up to 4,000 visible text characters to OpenAI's `omni-moderation-latest` moderation model.

Content classification is separate from security. It does not change the URL risk score, verdict, or security confidence. Moderation scores are signals, not proof, and automated results can be wrong. News, education, and health pages may trigger weak **Possible** results.

OpenAI is optional. If the key is missing, the call fails, or the 5-second timeout expires, PhishGuard keeps the local result and does not stop the scan. Moderation requests are limited to 30 calls per minute. No URL is sent to OpenAI.

Downloaded page text is kept only in server memory for this classification. It is not stored in PostgreSQL or Redis, logged, sent back to the browser, or rendered as HTML. Only small category labels, confidence, engines, and evidence-source names are saved.

Images are not classified yet. The inspector handles HTML text only, and image moderation would require additional image download and safety controls. It is intentionally not enabled in this stage.

## Project folders

- `src/app` — the home page and the `/api/scan` endpoint.
- `src/components` — the URL form and the two separate result cards.
- `src/lib/url` — URL validation and normalization.
- `src/lib/engines/security` — security rules, brand names, and scoring.
- `src/lib/inspector` — safe HTML download and page analysis for Deep Scan.
- `src/lib/engines/content` — local and optional OpenAI website content classification.
- `tests` — URL validation, scoring, and mocked scan, cache, and rate-limit tests.

## Security notes

- Do not paste private or sensitive URLs into a public demo.
- Local/private network destinations are rejected before every Deep Scan connection and redirect.
- Brand and URL rules are simple clues and may miss threats or flag safe sites.
- If Upstash is unavailable, the in-memory rate-limit fallback resets when the server restarts and is not shared across instances.
- Deep Scan protections against server-side request forgery (SSRF) and DNS rebinding must remain enabled.

## Disclaimer

This is an automated estimate based on URL text, threat-intelligence checks, and optional safe HTML facts. It is not a guarantee and is not a substitute for security software or careful judgment.

## Roadmap

1. **Stage 1:** URL analysis MVP (this stage).
2. **Stage 2:** PostgreSQL and Prisma scan history (this stage).
3. **Stage 3:** Redis cache and shared rate limits (this stage).
4. **Stage 4:** Threat intelligence checks.
5. **Stage 5A:** Safe page inspection without a browser or JavaScript execution.
6. **Stage 5B:** Separate website content classification.
7. **Stage 6:** Accounts, admin tools, Docker, and CI.

## License

This project is released under the MIT License. See [LICENSE](./LICENSE).
