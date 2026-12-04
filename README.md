# Hex Banker website

Static site for https://hexbanker.com. Hand-written HTML and CSS: no build step, no JavaScript, no trackers, no external fonts.

- `/` landing page, `/privacy/` privacy policy, `/support/` support page, `404.html`
- `style.css` shared styles, `favicon.svg`, `robots.txt`, `sitemap.xml`
- `CNAME` holds the custom domain; `.nojekyll` turns off Jekyll processing

## Publishing
GitHub Pages serves this repo from the `main` branch, folder `/` (Settings > Pages). Merging to `main` publishes. Make changes on a branch and open a pull request.

## Editing
Edit the HTML files directly. Pages use absolute paths (`/style.css`), so preview with a local server from the repo root, e.g. `python3 -m http.server`. If you change the privacy policy, update its "Last updated" date. Keep the contact address as support@hexbanker.com.
