# Secure Lens

Secure Lens helps you check a website for security problems and shows you how to fix them.

It's built for website owners, developers and security engineers. You give it a website you're allowed to test, it runs a set of safe checks, and it explains what it found. AI then suggests fixes you can apply.

**Live website:** https://securelens1-repo.netlify.app/

> Only scan websites that you own or have written permission to test.

---

## What it does

1. Scans a website using several security checks.
2. Combines the results and removes duplicates.
3. Helps you see which problems to deal with first.
4. Uses AI to suggest fixes for Nginx, Apache, Express and Caddy.
5. Gives you `curl` commands to check that a fix worked.
6. Creates a report you can share.

---

## What it checks

| Check | What it looks for |
|---|---|
| **Headers and cookies** | Missing or weak browser protections (such as HSTS, CSP and clickjacking protection), unsafe cookie settings, and server details that are exposed |
| **HTTPS certificate (testssl adapter)** | Expired or untrusted certificates, TLS versions and weak encryption |
| **Technology detection (WhatWeb)** | What the site is built with, such as WordPress, Shopify, React or Next.js |
| **Passive checks (OWASP ZAP adapter)** | Forms without CSRF protection, insecure content on HTTPS pages, exposed `.git` or `.env` files, and what `robots.txt` reveals |
| **Configuration checks (Nuclei)** | Risky CORS settings, open folder listings and public API documentation |
| **Port check (Nmap, optional)** | Whether web ports 80, 443, 8080 and 8443 are open |

These checks are designed to be gentle. They don't try to break into or damage the site.

---

## How it works

```
React frontend (dashboard, scans, AI Copilot)
                  |
              REST API
                  |
Express backend (login, safety checks, scan manager)
                  |
          +-------+-------+
          |               |
   Security checks    Google Gemini
                     (AI suggestions)
```

---

## Built-in safety

Someone could try to misuse a scanner to reach private systems (this is called SSRF). Secure Lens guards against this:

- **Private addresses are blocked**, including your own machine, internal networks and cloud metadata services.
- **Sensitive ports are blocked**, such as those used by SSH, email and databases.
- **Addresses are checked twice**, when a scan is created and again just before connecting. This protects against DNS rebinding, where a domain switches to a private address.
- **Permission is required.** A scan won't start until you confirm that you're authorized to test the site.

---

## Run it on your computer

**You need:** Node.js 18 or newer, npm or pnpm, and a Gemini API key.

```bash
# 1. Download the project
git clone <repository_url>
cd secure-lens

# 2. Install the packages
npm install

# 3. Create your settings file
cp .env.example .env
```

Open `.env` and add your key:

```
GEMINI_API_KEY=your_gemini_api_key
```

Then start the app:

```bash
npm run dev
```

Open http://localhost:3000 in your browser.

### Demo login

- **Email:** `analyst@securelens.local`
- **Password:** `SecurityLens2026!`

You can also create your own account from the Sign In window.

---

## AI setup

The AI runs on the server through the `@google/genai` library. The default model is `gemini-3.8-flash`, and you can change it with the `AI_MODEL` setting.

Your API key stays on the server. It is never sent to the browser or written to logs.

To check that the AI is working, go to **Settings > AI Security Engine Status** and click **Test AI Connection**.

---

## Reports

You can export the results of any finished scan as:

- **HTML:** a printable report with a summary, security score, method, findings, suggested fixes and limitations.
- **JSON:** structured data for other tools, such as ticketing systems or CI/CD pipelines.

The raw evidence from each scan is kept unchanged and shown separately from the AI's explanations.

---

## Run the tests

```bash
npm test
```

The tests cover address blocking, DNS checks, password protection, login expiry, duplicate removal and report creation.

---

## Limitations

Secure Lens is a defensive tool. An automated scan can't find everything, and it doesn't replace manual penetration testing, business logic reviews or a full code review.

---

## License

Apache 2.0
