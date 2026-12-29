# chi-system vendor (SMS)

- Version: chi-system **v2.2.0**
- Source: https://github.com/47tsai/chi-system
- Pinned commit: `c075576b1672874fda21570cc5114a90e351a82a`

## Files

- `tokens.css` / `components.css` / `theme.js` / `motion.js` are verbatim copies of `dist/` at the pinned commit (sms subset in chi-system `scripts/sync-site.mjs`).
- Logo is NOT vendored (binary). The inbox uses pinned `raw.githubusercontent.com/47tsai/chi-system/<commit>/dist/logo/chi-b.png` / `chi-w.png` URLs instead.

## How the Worker serves them

A single-file Worker has no static-asset directory, so `src/vendor/*.js` hold the same contents wrapped as `String.raw` template literals; Wrangler bundles them and the Worker serves them at `/chi-system/tokens.css`, `/chi-system/components.css`, `/chi-system/theme.js`, `/chi-system/motion.js`.

## motion.js

`motion.js` provides `ChiNumber` (rolling count badges in the inbox header). It is loaded via the `/chi-system/motion.js` route (synchronous `<script>` in `<head>`); under `prefers-reduced-motion` it renders plain formatted numbers with no rolling.

## Do not inline theme.js into PAGE

Its header comment contains `</script>`, which would close a `<script>` tag early. Always load it via the `/chi-system/theme.js` route (synchronous `<script>` in `<head>`, before the stylesheets).

## Updating

Copy the new `dist/` files here, regenerate `src/vendor/*.js` with identical content, update the pinned commit in `src/index.js`, this README and the tests, then run `npm test` (it asserts vendor and public copies match, and that no floating old-system link remains).

## Theme key

Old key `chi-sms-theme` is NOT migrated. After migration the first open defaults to `system` (`chi-theme-mode`).
