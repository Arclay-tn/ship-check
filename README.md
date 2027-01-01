# ship-check

Check a deployed app for two common launch mistakes: missing security headers, and secret API keys shipped inside the JavaScript that browsers download. Made for apps built with Lovable, Bolt, v0, Replit, Cursor or Claude Code.

In our [study of 804 live apps launched on Show HN](https://automatic-qa.arclay.tn/research/vibe-coded-apps-2026?utm_source=github&utm_medium=readme&utm_campaign=ship-check) (9 December 2026), 87% sent no Content-Security-Policy.

## What it checks

- **Seven security headers**: Strict-Transport-Security, Content-Security-Policy, X-Content-Type-Options, frame protection (X-Frame-Options or CSP `frame-ancestors`), Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy. You get a score out of 7, each missing header, and a one-line fix. For context, the average of 4,326 top sites is 2.78/7.
- **Exposed secret keys** in the homepage HTML and the scripts it loads (critical): Supabase `service_role`, OpenAI, Anthropic, Stripe `sk_live_`/`rk_live_`, GitHub tokens, SendGrid, Resend, AWS access key IDs, Slack tokens. For each one you get the key type, where to look in your code, and what to do. The key value is never printed. At most the first 4 characters are shown.
- **Public-by-design keys** (Supabase anon key, Google browser key) are reported as notes with a checklist: turn on Row Level Security with policies on every table, and restrict Google keys to your domains and APIs.
- **Source maps**: how many script files point to a source map. Public `.map` files let anyone read your original source code.

## Use it (10 seconds)

```sh
npx github:Arclay-tn/ship-check https://your-app.vercel.app
```

Options:

- `--json` prints the result as JSON.
- `--fail-on critical|any|none` sets when the exit code is 1. `critical` (default): a critical secret was found. `any`: any secret (critical or high) or any missing header. `none`: never fail on results.
- Exit code 2 means the check could not run (bad URL, site unreachable, address not public).

Requires Node 20 or newer. No dependencies.

## GitHub Action

Add it after your deploy step. Vercel example:

```yaml
name: deploy
on: [push]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npx vercel deploy --prod --yes --token ${{ secrets.VERCEL_TOKEN }}
      - uses: Arclay-tn/ship-check@v1
        with:
          url: https://your-app.vercel.app
          fail-on: critical
```

Netlify example:

```yaml
      - run: npx netlify deploy --prod --dir=dist --auth ${{ secrets.NETLIFY_AUTH_TOKEN }} --site ${{ secrets.NETLIFY_SITE_ID }}
      - uses: Arclay-tn/ship-check@v1
        with:
          url: https://your-app.netlify.app
```

## Sample output

```
ship-check: your-app.vercel.app (homepage and 3 script files)

Security headers: 2/7 (average of 4,326 top sites: 2.78/7)
  missing Content-Security-Policy: Send a Content-Security-Policy that lists where scripts may load from; ...
  missing Referrer-Policy: Send "Referrer-Policy: strict-origin-when-cross-origin".
  ...

Exposed secret keys: 1
  [CRITICAL] Stripe secret key (starts sk_l…)
    look for: a string starting with "sk_live_" or "rk_live_"
    fix: A live Stripe secret or restricted key can issue refunds, read customers and create charges. Roll it in the Stripe dashboard now; ...

Public by design, check the safeguard:
  note: Supabase anon (public) key
    look for: the key passed to createClient() next to your supabase.co URL
    checklist: The anon key is meant to be public, so only Row Level Security protects your data. ...

Script files that point to a source map: 0

Check every page after each release: https://automatic-qa.arclay.tn/for-ai-coders?utm_source=github&utm_medium=readme&utm_campaign=ship-check
```

## What it does not do

- It visits your homepage once, plus the same-site script files that page loads (at most 20 files, 2 MB each, 12 MB in total, 20 seconds). It never guesses paths such as `/.env`.
- No login. It sees what a signed-out visitor's browser sees, so keys that only load after login are not found.
- It never uses a key it finds. It does not call any provider's API.
- It does not test your backend, your database policies or your other pages. A clean result is not proof that the app is secure.
- It only connects to public addresses. Private, loopback and cloud-metadata addresses are refused, including after redirects.

## Privacy

It runs on your machine (or your CI runner). The only network traffic is to the URL you give it and the scripts that site serves. Nothing is sent to Arclay or anyone else, and nothing is stored.

## License

MIT. Made by Arclay ([Automatic QA](https://automatic-qa.arclay.tn/for-ai-coders?utm_source=github&utm_medium=readme&utm_campaign=ship-check)).

## CI when GitHub minutes run out

Run `scripts/ci-local.sh`; its pass is the merge evidence. It mirrors `.github/workflows/ci.yml`. Branches: dev -> staging -> main.
