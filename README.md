# Agent Gate and The Bureaucracy Index

Agent Gate is a small scoring service, and The Bureaucracy Index is the score it produces. The score rates how much red tape a company puts in front of people, from 0 (leanest) to 100 (heaviest), by reading that company's public terms, documentation, and governance pages. The score comes from a fixed formula:

`BI = 100 x (0.45 x PRIR + 0.40 x SHER + 0.15 x TWR)`

The web page shows verified benchmark scores for six companies, lets you try the formula on your own sentence counts, and checks that a domain you type is a public company website. On this static page, live domain scoring runs in demo mode and says so on screen.

Built by [ISU Studio](https://intergalacticunlimited.com/studio/).

## What is in this repository

* `index.html`, `app.js`, `styles.css`, `_headers`: the static web page. It makes no network calls.
* `worker/src/index.js`: the Cloudflare Worker source for the scorer. Routes: `GET` or `POST /score`, `POST /mcp`, `GET /health`.
* `worker/wrangler.toml`: Worker configuration with no secrets.
* `worker/test/`: the Worker's offline tests.

## Run the web page locally

No install is needed. From the repository root:

```bash
python3 -m http.server 8080
```

Then open http://127.0.0.1:8080/ in a browser.

## Run the tests

Needs Node.js 20 or newer. There are no package dependencies.

```bash
npm test
```

This runs `node --test worker/test/*.test.mjs`.

## Run the Worker locally (optional)

Needs [Wrangler](https://developers.cloudflare.com/workers/wrangler/). From `worker/`:

```bash
npx wrangler dev
```

The Worker is not deployed from this repository. Without keys it runs in a clearly labelled stub mode, and the page above does not call it.

### Environment variables

All are optional. Set secrets with `wrangler secret put NAME` or in a local `.dev.vars` file, which must never be committed. No values are included here.

| Name | Purpose |
|---|---|
| `CONIFER_GATEWAY_API_KEY` | Key for the primary model lane, the Conifer Gateway. Unset means stub mode. |
| `CONIFER_GATEWAY_BASE_URL` | Conifer Gateway endpoint. Defaults to `https://gateway.conifer.build/v1/chat/completions`. |
| `CONIFER_WORKSPACE` | Conifer workspace name sent in the `X-Conifer-Workspace` header. |
| `SECONDARY_GATEWAY_URL`, `SECONDARY_GATEWAY_KEY` | Optional secondary model lane. |
| `CEREBRAS_API_KEY` | Optional fallback model lane. |
| `RATE_LIMIT_SALT` | Salt for hashing client addresses in the rate limiter. |
| `ADMIN_REFRESH_TOKEN` | Token that allows a forced refresh of a cached score. |
| `BI_HOURLY_CAP`, `BI_DAILY_CAP`, `BI_IP_MINUTE_CAP`, `BI_IP_HOURLY_CAP` | Optional rate limit overrides. |

The `RATE_LIMITER` Durable Object binding in `wrangler.toml` is required. If it is missing, fresh scoring fails closed with HTTP 503.
