# CHABI brand guide

<p>
  <img src="../assets/logo-light.svg" alt="CHABI (চাবি) — One Key. Every Identity." width="440">
</p>

**CHABI (চাবি)** is Bangla for *key*: the ordinary key that opens a door. The product
gives every application one key to identity: sign-in, tokens, sessions, roles and
permissions. The name comes from Bangladesh, but the product is built for developers
everywhere, and the brand should read that way: a serious piece of infrastructure
with a distinctive name.

## Name

| Use | Form | Example |
|---|---|---|
| Brand, logo, headings, first mention | **CHABI** | "CHABI — One Key. Every Identity." |
| Running text | **Chabi** | "Your services verify Chabi's tokens locally." |
| Bangla representation | **চাবি** | Next to the wordmark, or in parentheses at first mention: CHABI (চাবি) |
| Code, commands, paths, images | `chabi` | `chabi serve`, `ghcr.io/rabbicse/chabi`, `chabi.v1` |
| Environment variables | `CHABI_` | `CHABI_ADMIN_KEY` |

Pronounced *CHAH-bee*. Do not write "Chabi.io", "ChaBi" or "CHABI IAM", and do not
translate the name.

Keep generic words generic. A *signing key*, an *API key*, an *encryption key* and an
*admin key* are technical terms and are never renamed or capitalised for the brand.

The product was called **Keyora** until version 0.3.0. Mention that only where it
helps someone upgrade ([migrating from Keyora](migrating-from-keyora.md)).

## Taglines

- Primary: **One Key. Every Identity.**
- Alternative: **Your Identity. Your Access. Your Control.**
- Closing line: *Build secure identity infrastructure. Keep integration simple.*

Use one tagline per surface. Do not invent new ones for individual pages.

## Logo

<p>
  <img src="../assets/logo-mark.svg" alt="CHABI mark" width="96">
</p>

The mark is a key drawn from three ideas:

- **The bow is a keyhole.** The key and what it opens are one shape: access granted
  by the right credential.
- **The shaft is a মাত্রা (matra).** Bangla letters, চাবি among them, hang from a
  horizontal headline called the matra. The key's shaft is that line.
- **The teeth hang from it** the way strokes of Bangla letters hang from the matra,
  and they are uneven, like the bit of a real key.

The reference to the script is geometric and quiet: no ornament, no flag colours, no
padlock.

| File | Use |
|---|---|
| [`assets/logo-mark.svg`](../assets/logo-mark.svg) | Avatars, favicons, app icons, anywhere square (works down to 16 px) |
| [`assets/logo-light.svg`](../assets/logo-light.svg) | Wordmark lockup on light backgrounds |
| [`assets/logo-dark.svg`](../assets/logo-dark.svg) | Wordmark lockup on dark backgrounds |
| [`assets/social-preview.png`](../assets/social-preview.png) | GitHub social preview (1280 × 640) |

**Do**

- Keep clear space around the mark of at least a quarter of its width.
- Use the mark on its own ink tile, as supplied.
- Show চাবি after CHABI in the lockup, in the same blue as the key.

**Don't**

- Recolour the key, add gradients, shadows or outlines, or rotate it.
- Put the key on a busy photo, or on blue without the ink tile.
- Redraw চাবি in a decorative or calligraphic face.

The lockups set CHABI and চাবি as live text in system fonts, so the Bangla renders
with the viewer's Bangla font (Noto Sans Bengali, Kohinoor Bangla, Nirmala UI and
others). For print or anywhere fonts cannot be relied on, export the text as outlines.

## Colour

| Token | Hex | Use |
|---|---|---|
| Ink | `#14171C` | Mark tile, text on light, dark surfaces |
| Blue | `#007AFF` | The key and চাবি in the light logo, the mark and app icons; accents on light |
| Blue (dark) | `#0A84FF` | The key and চাবি in the dark logo and social preview; accents on dark |
| Paper | `#F6F4EF` | Light surfaces |
| Slate | `#5A6272` | Secondary text on light |
| Mist | `#A3AAB8` | Secondary text on dark |

These are the macOS system blues for light and dark mode. Blue is an accent, not a text
colour for paragraphs or links: on white, `#007AFF` does not reach WCAG AA contrast for
body text. Use Ink for text on light backgrounds, and Blue only for large or bold
accents.

Colour carries no meaning in diagrams and interfaces on its own; pair it with labels.

## Typography

| Role | Typeface |
|---|---|
| Wordmark and headings | The platform's UI sans (`-apple-system`, Segoe UI, Inter, Helvetica, Arial), bold to extra bold, CHABI tracked slightly open |
| Bangla | Noto Sans Bengali (open licence), falling back to the platform's Bangla font |
| Body | The same UI sans, regular |
| Code | The platform's monospace (SF Mono, Cascadia Code, JetBrains Mono, Menlo, Consolas) |

No web fonts are required anywhere, so documentation and examples stay fast and work
offline.

## Voice

CHABI talks like a careful senior engineer explaining a system to a colleague.

- **Plain and specific.** "Refresh tokens rotate on every use and a reused one revokes
  the session", not "enterprise-grade token security".
- **Honest about status.** Say what is implemented, what is experimental and what is
  planned. Never claim a certification, audit or standards conformance that has not
  happened.
- **Security first, without fear.** Explain the threat and the defence; do not sell
  with alarm.
- **Global by default.** Write for developers whose first language is not English:
  short sentences, no idioms, no culture-specific jokes. The Bangla name is a point of
  pride, not a theme.
- **Developer-first.** Show the request and the response. Commands must run as
  written.

## Product surfaces

- **README and docs:** the light or dark lockup at the top, then the tagline. Headings
  in sentence case.
- **CLI:** the binary is `chabi`; log lines and errors say "chabi" or "Chabi", never the
  tagline.
- **Container images and packages:** `chabi`, all lower case.
- **Future dashboards:** Ink and Paper surfaces, Blue for the primary action and the
  current navigation item, the mark in the top-left corner.
