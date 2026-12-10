# PhishGuard

PhishGuard is a beginner-friendly website that checks a pasted URL for common warning signs. It gives a risk score, a verdict, the reasons for the score, and a safety recommendation.

## Features

- Checks URL text without visiting or downloading anything from the submitted website.
- Normalizes supported URLs and blocks local or private network addresses.
- Shows a score from 0 to 100, a verdict, confidence, evidence, and recommendations.
- Keeps website content classification separate as a later-stage feature.
- Includes a small in-memory API rate limit.

## How it works

1. Paste a URL and choose **Analyze**.
2. The server validates and normalizes the URL, then calculates its SHA-256 hash.
3. Simple rules look for patterns such as HTTP, a URL shortener, a suspicious word, or a brand lookalike.
4. The rules add points to make a score. A result is an estimate, not proof that a website is safe or harmful.

PhishGuard does **not** make a network request to the submitted URL in this stage.

## Run on Windows

Install Node.js 20.9 or newer, then open PowerShell in this folder:

```powershell
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000).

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
- `tests` — URL validation and scoring tests.

## Security notes

- Do not paste private or sensitive URLs into a public demo.
- Local/private network hosts are rejected to prepare for possible deep scanning later.
- Brand and URL rules are simple clues and may miss threats or flag safe sites.
- The in-memory rate limit resets when the server restarts and is not shared across instances.
- Future scanning must keep protections against server-side request forgery (SSRF).

## Disclaimer

This is an automated estimate based on the URL text only. It is not a guarantee and is not a substitute for security software or careful judgment.

## Roadmap

1. **Stage 1:** URL analysis MVP (this stage).
2. **Stage 2:** PostgreSQL and Prisma scan history.
3. **Stage 3:** Redis cache and shared rate limits.
4. **Stage 4:** Threat intelligence APIs.
5. **Stage 5:** Deep scan with Playwright and content classification.
6. **Stage 6:** Accounts, admin tools, Docker, and CI.

## License

This project is released under the MIT License. See [LICENSE](./LICENSE).
